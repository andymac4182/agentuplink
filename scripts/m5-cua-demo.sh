#!/usr/bin/env bash
# M5 Lane B end-to-end demo: a consumer on the macOS host drives the synthetic
# fixture app inside a disposable Tart guest THROUGH A LOCAL RELAY.
#
#   consumer (host, curl HTTP/2) -> tunnel-relay (host) -> tunnel-exit-node
#   (guest, --features cua, AGENT_TUNNEL_CUA_LANE_B=1) -> cua-computer-server
#   0.3.46 (guest loopback) -> Xorg + fixture app (guest)
#
# SAFETY. Every screen capture and every input event happens INSIDE the guest.
# Nothing on the host captures a screen or synthesises input, and nothing here
# needs the host to grant Screen Recording or Accessibility. The guest is a
# fresh clone of cua-golden, deleted on every exit. Input is sent only after
# a capture taken THROUGH THE TUNNEL shows the fixture's five markers, and the
# relay's consumer and device ports must each have the relay as their only
# listener before the first request (the same two gates scripts/m5-cua-vm.sh
# applies to its probe).
#
# Usage:
#   TEST_REDIS_URL=redis://127.0.0.1:63790/0 scripts/m5-cua-demo.sh [OUTDIR]
#
# Environment:
#   TEST_REDIS_URL     plaintext disposable Redis (a TLS terminator is put in
#                      front of it; relay serve requires rediss://)
#   GUEST_BIN_DIR      directory holding aarch64-unknown-linux-gnu
#                      tunnel-exit-node (built --features cua) and tunnel-deadman
#   RELAY_BIN          host tunnel-relay (default: cargo build it)
#   TART               tart binary (default: tart on PATH; pinned 2.38.0)
#   M5_CUA_CONTROLLERS=1   check two more synthetic callers on this fresh guest
#   M5_CUA_CLUSTER_MODE=1  route two runs through relay-b to the relay-a owner
#   M5_CUA_CLUSTER_LEASE_REVOCATION=1  opt into the no-input M5-C05 subcase
#   M5_CUA_CLUSTER_LOST_ANSWER=1  drop one successful answer in the fresh guest
#   M5_CUA_CANCEL_AFTER_DISPATCH=1  abort a caller after one confirmed guest click
#   M5_CUA_PROCESS_LOSS=1  restart the guest backend after one confirmed click
#   KEEP_VM=1          do not delete the clone (for debugging only)
#
# Prerequisite: OpenSSL >= 3.5 with ML-DSA-65 support. The direct device
# listener and exit-node certificate roots use ML-DSA-65. The host consumer and
# Redis TLS fixtures use separate classical RSA certificates for curl/Python.
set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TART="${TART:-tart}"
VM_SCRIPT="${ROOT}/scripts/m5-cua-vm.sh"
TOOLS="${ROOT}/scripts/m5-cua-demo.py"
# shellcheck source=scripts/m5-cua-recovery.sh
source "${ROOT}/scripts/m5-cua-recovery.sh"
NONCE="$(openssl rand -hex 6)"
HEAD="$(git -C "${ROOT}" rev-parse --short HEAD)$(git -C "${ROOT}" diff --quiet || echo +dirty)"
VM="cua-demo-${NONCE}"
# Physical path: `tunnel-relay` refuses a Redis CA path through a symlink,
# and macOS's TMPDIR (/var -> /private/var) is one.
WORK="$(cd "$(mktemp -d "${TMPDIR:-/tmp}/m5-cua-demo.${NONCE}.XXXX")" && pwd -P)"
OUT="${1:-${WORK}/evidence}"
RUN_STARTED_MS="$(python3 -c 'import time; print(int(time.time() * 1000))')"
RELAY_HOST="relay.cua-demo.test"
ISSUER="https://issuer.m5-cua-demo.invalid/"
AUDIENCE="agent-tunnel"
RECORDS="${ROOT}/examples/m6-catalog-cua.toml"
DEVICE="33333333-3333-4333-8333-333333333333"
SERVICE="77777777-7777-4777-8777-777777777777"
SUBJECT="trial-user"
NAMESPACE="m5-cua-demo-${NONCE}"
DEMO_TEXT="agentuplink-demo"
CLUSTER_MODE="${M5_CUA_CLUSTER_MODE:-0}"
CLUSTER_LEASE_REVOCATION="${M5_CUA_CLUSTER_LEASE_REVOCATION:-0}"
CLUSTER_LOST_ANSWER="${M5_CUA_CLUSTER_LOST_ANSWER:-0}"
CANCEL_AFTER_DISPATCH="${M5_CUA_CANCEL_AFTER_DISPATCH:-0}"
PROCESS_LOSS="${M5_CUA_PROCESS_LOSS:-0}"
OWNER_LOSS="${M5_CUA_CLUSTER_OWNER_LOSS:-0}"
HARNESS_BIN="${M5_CUA_CLUSTER_HARNESS_BIN:-${ROOT}/target/debug/tunnel-test-harness}"
if [ "${CLUSTER_MODE}" = 1 ]; then RELAY_HOST="localhost"; fi

die() { echo "m5-cua-demo: $*" >&2; exit 1; }
log() { echo "m5-cua-demo: $*" >&2; }
case "${M5_CUA_CONTROLLERS:-0}" in
  0|1) ;;
  *) die "M5_CUA_CONTROLLERS must be 0 or 1" ;;
esac
case "${CLUSTER_MODE}" in
  0|1) ;;
  *) die "M5_CUA_CLUSTER_MODE must be 0 or 1" ;;
esac
case "${CLUSTER_LEASE_REVOCATION}" in
  0|1) ;;
  *) die "M5_CUA_CLUSTER_LEASE_REVOCATION must be 0 or 1" ;;
esac
case "${CLUSTER_LOST_ANSWER}" in
  0) ;;
  1)
    [ "${CLUSTER_MODE}" = 1 ] || die "lost-answer testing requires a fresh cluster guest"
    [ "${CLUSTER_LEASE_REVOCATION}" = 0 ] || die "lost-answer and lease revocation require separate runs"
    [ "${M5_C23_RECOVERY}" = 0 ] || die "lost-answer and M5-C23 recovery require separate runs"
    # shellcheck source=scripts/m5-cua-lost-answer.sh
    source "${ROOT}/scripts/m5-cua-lost-answer.sh"
    export M5_CUA_CLUSTER_LOST_ANSWER=1
    M5_CUA_RESIDUE_PROBE=0
    ;;
  *) die "M5_CUA_CLUSTER_LOST_ANSWER must be 0 or 1" ;;
esac
case "${CANCEL_AFTER_DISPATCH}" in
  0) ;;
  1)
    [ "${CLUSTER_LOST_ANSWER}${CLUSTER_LEASE_REVOCATION}${M5_C23_RECOVERY}" = 000 ] ||
      die "cancellation requires a separate run from lost-answer, revocation and M5-C23"
    [ "${KEEP_VM:-0}" = 0 ] || die "cancellation requires a disposable guest"
    M5_CUA_RESIDUE_PROBE=0
    ;;
  *) die "M5_CUA_CANCEL_AFTER_DISPATCH must be 0 or 1" ;;
esac
case "${PROCESS_LOSS}" in
  0) ;;
  1)
    [ "${CLUSTER_MODE}${CANCEL_AFTER_DISPATCH}${M5_C23_RECOVERY}" = 000 ] ||
      die "backend process loss requires its own single-relay guest run"
    [ "${KEEP_VM:-0}" = 0 ] || die "backend process loss requires a disposable guest"
    M5_CUA_RESIDUE_PROBE=0
    ;;
  *) die "M5_CUA_PROCESS_LOSS must be 0 or 1" ;;
esac
case "${OWNER_LOSS}" in
  0) ;;
  1)
    [ "${CLUSTER_MODE}${CLUSTER_LOST_ANSWER}${CLUSTER_LEASE_REVOCATION}${CANCEL_AFTER_DISPATCH}${PROCESS_LOSS}${M5_C23_RECOVERY}" = 100000 ] ||
      die "relay owner loss requires a separate three-relay guest run"
    [ "${KEEP_VM:-0}" = 0 ] || die "relay owner loss requires a disposable guest"
    export M5_CUA_CLUSTER_OWNER_LOSS=1
    M5_CUA_RESIDUE_PROBE=0
    # shellcheck source=scripts/m5-cua-cluster-owner-loss.sh
    source "${ROOT}/scripts/m5-cua-cluster-owner-loss.sh"
    ;;
  *) die "M5_CUA_CLUSTER_OWNER_LOSS must be 0 or 1" ;;
esac
if [ "${CLUSTER_MODE}" = 1 ]; then M5_CUA_CONTROLLERS=1; fi
if [ "${CLUSTER_LEASE_REVOCATION}" = 1 ]; then
  [ "${CLUSTER_MODE}" = 1 ] || die "M5-C05 lease revocation requires the three-relay cluster fixture"
  [ "${M5_C23_RECOVERY}" = 0 ] || die "M5-C05 lease revocation and M5-C23 recovery are separate opt-in fixtures"
fi
if [ "${CLUSTER_MODE}" = 1 ]; then
  [ "${KEEP_VM:-0}" != 1 ] || die "cluster mode always removes its fresh guest; KEEP_VM=1 is not supported"
  [ "${M5_C23_RECOVERY}" = 0 ] || die "M5 C23 recovery is a separate fixture and cannot run in cluster mode"
  [ -x "${HARNESS_BIN}" ] || die "M5_CUA_CLUSTER_HARNESS_BIN is missing or not executable: ${HARNESS_BIN}"
fi
require_mldsa65() {
  probe="$1/.mldsa-65-probe"
  if ! openssl req -new -newkey ML-DSA-65 -nodes -subj "/CN=agent-uplink ML-DSA capability probe" \
    -keyout "${probe}-key.pem" -out "${probe}.csr" >/dev/null 2>&1; then
    die "OpenSSL >= 3.5 with ML-DSA-65 support is required for direct device mTLS (found: $(openssl version 2>/dev/null || echo unknown))"
  fi
  rm -f "${probe}-key.pem" "${probe}.csr"
}
require_mldsa65 "${WORK}"

: "${TEST_REDIS_URL:?TEST_REDIS_URL (a disposable plaintext Redis) is required}"
REDIS_HOSTPORT="${TEST_REDIS_URL#redis://}"; REDIS_HOSTPORT="${REDIS_HOSTPORT%%/*}"
REDIS_DB="${TEST_REDIS_URL##*/}"; [ -n "${REDIS_DB}" ] && [ "${REDIS_DB}" != "${TEST_REDIS_URL}" ] || REDIS_DB=0
: "${GUEST_BIN_DIR:?GUEST_BIN_DIR must hold aarch64 tunnel-exit-node (--features cua) and tunnel-deadman}"
for bin in tunnel-exit-node tunnel-deadman; do
  [ -x "${GUEST_BIN_DIR}/${bin}" ] || die "${GUEST_BIN_DIR}/${bin} is missing"
  file "${GUEST_BIN_DIR}/${bin}" | grep -q 'ELF 64-bit.*aarch64' || die "${bin} is not an aarch64 ELF"
done

mkdir -p "${OUT}"
echo "nonce=${NONCE} head=${HEAD} m5-cua-demo start $(date +%Y-%m-%dT%H:%M:%S%z) vm=${VM} namespace=${NAMESPACE} cluster=${CLUSTER_MODE}" | tee "${OUT}/run.txt" >&2

CLEANUP=()
on_exit() {
  local i
  if [ -n "${CLUSTER_PID:-}" ]; then
    : >"${CLUSTER_STOP_PATH}"
    wait "${CLUSTER_PID}" 2>/dev/null || true
    CLUSTER_PID=""
  fi
  if [ -n "${CONSUMER_PID:-}" ]; then
    kill "${CONSUMER_PID}" 2>/dev/null || true
    wait "${CONSUMER_PID}" 2>/dev/null || true
  fi
  for ((i = ${#CLEANUP[@]} - 1; i >= 0; i--)); do ( eval "${CLEANUP[i]}" ) || true; done
}
trap on_exit EXIT
CLEANUP+=("rm -rf $(printf %q "${WORK}/secrets")")

# ---- host binaries ---------------------------------------------------------
if [ -z "${RELAY_BIN:-}" ]; then
  if [ "${CLUSTER_MODE}" = 0 ]; then
    log "building tunnel-relay"
    cargo build --locked -p tunnel-relay --bin tunnel-relay --manifest-path "${ROOT}/Cargo.toml" >&2
    RELAY_BIN="${CARGO_TARGET_DIR:-${ROOT}/target}/debug/tunnel-relay"
  fi
fi
if [ "${CLUSTER_MODE}" = 0 ]; then
  [ -x "${RELAY_BIN}" ] || die "no tunnel-relay at ${RELAY_BIN}"
fi

# ---- the disposable guest --------------------------------------------------
PATH="$(dirname "$(command -v "${TART}")"):${PATH}" "${VM_SCRIPT}" create "${VM}"
if [ "${KEEP_VM:-0}" != 1 ]; then
  CLEANUP+=("TART=$(printf %q "${TART}") $(printf %q "${VM_SCRIPT}") destroy $(printf %q "${VM}")")
fi
# `run` boots headless and refuses to return until a root capture INSIDE the
# guest shows the fixture's red marker.
GUEST_IP="$(TART="${TART}" "${VM_SCRIPT}" run "${VM}" | tail -1)"
case "${GUEST_IP}" in 192.168.64.*) ;; *) die "unexpected guest address ${GUEST_IP}";; esac
log "guest ${GUEST_IP} on Tart's private network"
gexec() { "${TART}" exec "${VM}" "$@"; }
gexec_in() { "${TART}" exec -i "${VM}" "$@"; }
capture_cua_backend_witness() {
  local output_path="$1"
  gexec_in sudo python3 - <<'PY' | python3 "${TOOLS}" backend-witness --run-id "${NONCE}" --out "${output_path}"
import hashlib, json, re, subprocess
from pathlib import Path

address = Path("/home/cua/cua-export/backend.address").read_text().strip()
match = re.fullmatch(r"127\.0\.0\.1:([0-9]{1,5})", address)
if match is None or not 1 <= int(match.group(1)) <= 65535:
    raise SystemExit("CUA backend address is absent or invalid")
port = match.group(1)
listeners = subprocess.run(
    ["ss", "-Hltnp", f"sport = :{port}"], check=True, capture_output=True, text=True
).stdout
pids = sorted(set(re.findall(r"\bpid=([0-9]+)", listeners)))
if len(pids) != 1:
    raise SystemExit("CUA backend port does not have exactly one guest process")
pid = int(pids[0])
stat = Path(f"/proc/{pid}/stat").read_text()
fields_after_comm = stat.rsplit(")", 1)[1].split()
if len(fields_after_comm) < 20:
    raise SystemExit("CUA backend process stat is incomplete")
print(json.dumps({
    "endpoint_sha256": hashlib.sha256(address.encode()).hexdigest(),
    "pid": pid,
    "start_ticks": int(fields_after_comm[19]),
}, sort_keys=True))
PY
}
gexec sudo bash /opt/cua-fixture/guest-manifest.sh >"${OUT}/manifest.json"
gexec cat /tmp/cua-fixture/state.json >"${OUT}/fixture-state-before.json"

# ---- synthetic PKI and identity issuer (host, in WORK/secrets) -------------
S="${WORK}/secrets"; mkdir -m 700 "${S}"
SYNTH_SERVER_CA_CERT="${S}/server-ca.pem"
SYNTH_SERVER_CA_KEY="${S}/server-ca-key.pem"
if [ "${CLUSTER_MODE}" = 1 ]; then
  SYNTH_SERVER_CA_CERT="${S}/local-server-ca.pem"
  SYNTH_SERVER_CA_KEY="${S}/local-server-ca-key.pem"
fi
openssl req -x509 -newkey ML-DSA-65 -nodes -days 1 -subj "/CN=m5-cua-demo synthetic direct server CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "${SYNTH_SERVER_CA_KEY}" -out "${SYNTH_SERVER_CA_CERT}" 2>/dev/null
openssl req -new -newkey ML-DSA-65 -nodes -subj "/CN=m5-cua-demo synthetic relay" \
  -keyout "${S}/relay-key.pem" -out "${S}/relay.csr" 2>/dev/null
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\n' \
  "${RELAY_HOST}" >"${S}/relay-ext.cnf"
openssl x509 -req -in "${S}/relay.csr" -CA "${SYNTH_SERVER_CA_CERT}" -CAkey "${SYNTH_SERVER_CA_KEY}" \
  -CAcreateserial -days 1 -extfile "${S}/relay-ext.cnf" -out "${S}/relay-cert.pem" 2>/dev/null
cat "${S}/relay-cert.pem" "${SYNTH_SERVER_CA_CERT}" >"${S}/relay-chain.pem"
openssl req -x509 -newkey ML-DSA-65 -nodes -days 1 -subj "/CN=m5-cua-demo synthetic device CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "${S}/device-ca-key.pem" -out "${S}/device-ca.pem" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=m5-cua-demo synthetic consumer CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "${S}/consumer-ca-key.pem" -out "${S}/consumer-ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=m5-cua-demo synthetic consumer" \
  -keyout "${S}/consumer-key.pem" -out "${S}/consumer.csr" 2>/dev/null
openssl x509 -req -in "${S}/consumer.csr" -CA "${S}/consumer-ca.pem" -CAkey "${S}/consumer-ca-key.pem" \
  -CAcreateserial -days 1 -extfile "${S}/relay-ext.cnf" -out "${S}/consumer-cert.pem" 2>/dev/null
cat "${S}/consumer-cert.pem" "${S}/consumer-ca.pem" >"${S}/consumer-chain.pem"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=m5-cua-demo synthetic Redis CA" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "${S}/redis-ca-key.pem" -out "${S}/redis-ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=m5-cua-demo synthetic Redis" \
  -keyout "${S}/redis-key.pem" -out "${S}/redis.csr" 2>/dev/null
openssl x509 -req -in "${S}/redis.csr" -CA "${S}/redis-ca.pem" -CAkey "${S}/redis-ca-key.pem" \
  -CAcreateserial -days 1 -extfile "${S}/relay-ext.cnf" -out "${S}/redis-cert.pem" 2>/dev/null
cat "${S}/redis-cert.pem" "${S}/redis-ca.pem" >"${S}/redis-chain.pem"
controller_args=()
if [ "${CLUSTER_MODE}" = 1 ]; then
  CLUSTER_DIR="${WORK}/cluster"
  mkdir -m 700 "${CLUSTER_DIR}"
  CLEANUP+=("rm -rf $(printf %q "${CLUSTER_DIR}")")
  # shellcheck source=scripts/m5-cua-cluster-env.sh
  source "${ROOT}/scripts/m5-cua-cluster-env.sh"
  m5_cua_cluster_paths
  RUST_LOG=warn "${HARNESS_BIN}" m5-cua-cluster-fixture 2>"${WORK}/cluster.log" &
  CLUSTER_PID=$!
  for _ in $(seq 1 300); do
    [ -s "${CLUSTER_SETUP_PATH}" ] && break
    kill -0 "${CLUSTER_PID}" 2>/dev/null || die "M5 cluster harness exited before setup: $(tail -8 "${WORK}/cluster.log")"
    sleep 0.2
  done
  [ -s "${CLUSTER_SETUP_PATH}" ] || die "M5 cluster harness did not publish setup"
  setup_values="$(python3 - "${CLUSTER_SETUP_PATH}" "${CLUSTER_DIR}" "${NONCE}" <<'PY'
import json, os, sys
setup = json.load(open(sys.argv[1]))
root = os.path.realpath(sys.argv[2])
tokens = setup["token_files"]
paths = [tokens["primary_token_file"], tokens["competitor_token_file"], tokens["ungranted_token_file"]]
if os.environ.get("M5_CUA_CLUSTER_LEASE_REVOCATION") == "1":
    paths.append(tokens["revocation_holder_token_file"])
if setup.get("schema") != "agentuplink.m5-cua-cluster-setup.v1" or setup.get("run_id") != sys.argv[3]:
    raise SystemExit("unsupported M5 cluster setup schema")
for path in paths:
    if os.path.commonpath((root, os.path.realpath(path))) != root or not os.path.isfile(path):
        raise SystemExit("cluster token file is outside the private fixture directory")
print(setup["device_id"])
print(setup["service_id"])
for path in paths:
    print(path)
PY
  )"
  setup_count="$(printf '%s\n' "${setup_values}" | wc -l | tr -d ' ')"
expected_setup_count=5
if [ "${CLUSTER_LEASE_REVOCATION}" = 1 ]; then expected_setup_count=6; fi
[ "${setup_count}" -eq "${expected_setup_count}" ] || die "M5 cluster setup is incomplete"
  DEVICE="$(printf '%s\n' "${setup_values}" | sed -n '1p')"
  SERVICE="$(printf '%s\n' "${setup_values}" | sed -n '2p')"
  PRIMARY_TOKEN_FILE="$(printf '%s\n' "${setup_values}" | sed -n '3p')"
  COMPETITOR_TOKEN_FILE="$(printf '%s\n' "${setup_values}" | sed -n '4p')"
  UNGRANTED_TOKEN_FILE="$(printf '%s\n' "${setup_values}" | sed -n '5p')"
if [ "${CLUSTER_LEASE_REVOCATION}" = 1 ]; then
  REVOCATION_HOLDER_TOKEN_FILE="$(printf '%s\n' "${setup_values}" | sed -n '6p')"
fi
  if [ "${M5_CUA_CONTROLLERS:-0}" = 1 ]; then
    controller_args=(--controller-tokens "${COMPETITOR_TOKEN_FILE}" "${UNGRANTED_TOKEN_FILE}")
  fi
else
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${S}/issuer-key.pem" 2>/dev/null
  python3 "${TOOLS}" jwks "${S}/issuer-key.pem" "${S}/jwks.json"
fi

# ---- Redis TLS terminator ----------------------------------------------------
if [ "${CLUSTER_MODE}" = 0 ]; then
  python3 "${TOOLS}" tls-forward "${S}/redis-chain.pem" "${S}/redis-key.pem" "${REDIS_HOSTPORT}" "${S}/redis-tls.port" &
  CLEANUP+=("kill $! 2>/dev/null")
  for _ in $(seq 1 50); do [ -s "${S}/redis-tls.port" ] && break; sleep 0.1; done
  REDIS_TLS_PORT="$(cat "${S}/redis-tls.port")"
  CLEANUP+=("python3 $(printf %q "${TOOLS}") redis-clean $(printf %q "${REDIS_HOSTPORT}") ${REDIS_DB} $(printf %q "${NAMESPACE}") >&2")
fi

# ---- relay configuration -------------------------------------------------------
if [ "${CLUSTER_MODE}" = 0 ]; then
  free_port() { python3 -c 'import socket,sys; s=socket.socket(); s.bind((sys.argv[1], 0)); print(s.getsockname()[1]); s.close()' "$1"; }
  CONSUMER_PORT="$(free_port 127.0.0.1)"
  DEVICE_PORT="$(free_port 127.0.0.1)"
  python3 - "${ROOT}/examples/m1-relay.toml" "${WORK}/relay.toml" <<EOF
import re, sys
text = open(sys.argv[1]).read()
values = {
    "consumer_bind": '"127.0.0.1:${CONSUMER_PORT}"',
    "device_bind": '"127.0.0.1:${DEVICE_PORT}"',
    "oidc_issuer": '"${ISSUER}"',
    "oidc_jwks_path": '"${S}/jwks.json"',
    "redis_url": '"rediss://localhost:${REDIS_TLS_PORT}/${REDIS_DB}"',
    "redis_namespace": '"${NAMESPACE}"',
    "device_tls_cert_chain": '"${S}/relay-chain.pem"',
    "device_tls_private_key": '"${S}/relay-key.pem"',
    "device_tls_client_ca": '"${S}/device-ca.pem"',
    "consumer_tls_cert_chain": '"${S}/consumer-chain.pem"',
    "consumer_tls_private_key": '"${S}/consumer-key.pem"',
    "node_id": '"relay-m5-cua-demo"',
    "deployment_incarnation": '"${NAMESPACE}"',
}
for key, value in values.items():
    text, count = re.subn(rf"(?m)^{key} = .*$", f"{key} = {value}", text)
    assert count == 1, key
text = 'redis_tls_root_ca_path = "${S}/redis-ca.pem"\n' + text + '\n[http_forward]\nprofiles = ["computer-v1"]\n'
open(sys.argv[2], "w").write(text)
EOF
fi

# ---- the device (guest): binaries, relay name, key, CSR ---------------------
log "installing the device binaries and the backend wrapper in the guest"
COPYFILE_DISABLE=1 tar -C "${GUEST_BIN_DIR}" -cf - tunnel-exit-node tunnel-deadman \
  | gexec_in sudo bash -c 'mkdir -p /opt/agentuplink/bin && tar -C /opt/agentuplink/bin -xf - && chmod 0755 /opt/agentuplink/bin/*'
gexec_in sudo install -m 0755 /dev/stdin /opt/cua-fixture/cua-backend-supervised.sh <"${ROOT}/tests/cua-fixture/cua-backend-supervised.sh"
if [ "${CANCEL_AFTER_DISPATCH}" = 1 ] || [ "${OWNER_LOSS}" = 1 ]; then
  gexec_in sudo install -m 0755 /dev/stdin /opt/cua-fixture/cua-cancel-supervised.sh \
    <"${ROOT}/tests/cua-fixture/cua-cancel-supervised.sh"
fi
if [ "${CLUSTER_LOST_ANSWER}" = 1 ] || [ "${CANCEL_AFTER_DISPATCH}" = 1 ] ||
   [ "${PROCESS_LOSS}" = 1 ] || [ "${OWNER_LOSS}" = 1 ]; then
  gexec_in sudo install -m 0755 /dev/stdin /opt/cua-fixture/cua-lost-answer.py <"${ROOT}/tests/cua-fixture/cua-lost-answer.py"
fi
# The relay's name, pinned in the disposable clone only.
echo "127.0.0.1 ${RELAY_HOST}" | gexec_in sudo tee -a /etc/hosts >/dev/null
# The guest reaches the relay's device listener through an SSH REVERSE forward
# over Tart's private network: guest 127.0.0.1:GUEST_PORT -> host
# 127.0.0.1:DEVICE_PORT. The relay binds host loopback only, so the host's
# application firewall (enabled, stealth mode, on the machine this was
# measured on) needs no exception, and nothing changes any host security
# setting. SSH authenticates the guest by the host key read over the
# hypervisor channel, exactly as m5-cua-vm.sh's probe does.
GUEST_PORT="$(gexec python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
SSH_STATE="${M5_CUA_VM_STATE:-${HOME}/.local/state/agentuplink-m5-cua-vm}"
[ -f "${SSH_STATE}/id_ed25519" ] || die "no probe SSH key at ${SSH_STATE}/id_ed25519 (built with cua-golden)"
hostkey="$(gexec cat /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $1, $2}')"
case "${hostkey}" in "ssh-ed25519 "?*) ;; *) die "could not read the guest's ed25519 host key";; esac
echo "${GUEST_IP} ${hostkey}" >"${S}/known_hosts"
GD=/home/cua/demo
gexec sudo -u cua mkdir -p "${GD}" /home/cua/cua-export
gexec_in sudo -u cua tee "${GD}/server-ca.pem" >/dev/null <"${S}/server-ca.pem"
python3 - "${ROOT}/examples/m1-client.toml" <<EOF | gexec_in sudo -u cua tee "${GD}/client.toml" >/dev/null
import re, sys
text = open(sys.argv[1]).read()
text, count = re.subn(r'(?m)^device_id = .*$', 'device_id = "${DEVICE}"', text)
assert count == 1, "expected one client device id"
text = re.sub(r'(?m)^relay_url = .*$', 'relay_url = "wss://${RELAY_HOST}:${GUEST_PORT}/v1/tunnel/control"', text)
if "${CLUSTER_MODE}" == "1":
    standard = "[rotation]\ninterval_seconds = 300\nhandshake_timeout_seconds = 10\noverlap_seconds = 30"
    fixture = "[rotation]\ninterval_seconds = 60\nhandshake_timeout_seconds = 1\noverlap_seconds = 2"
    text, count = text.replace(standard, fixture), text.count(standard)
    assert count == 1, "expected one default rotation policy"
start = text.index("[exports.")
end = text.index("\n\n", start)
backend_args = ', "native", "--m5-c23-test-nonce", "${NONCE}"' if "${M5_C23_RECOVERY}" == "1" else ""
if "${CLUSTER_LOST_ANSWER}" == "1":
    backend_args = ', "native", "--m5-lost-answer-nonce", "${NONCE}"'
if "${PROCESS_LOSS}" == "1":
    backend_args = ', "native", "--m5-process-loss-nonce", "${NONCE}"'
backend_command = "/opt/cua-fixture/cua-backend-supervised.sh"
if "${CANCEL_AFTER_DISPATCH}" == "1" or "${OWNER_LOSS}" == "1":
    backend_command = "/opt/cua-fixture/cua-cancel-supervised.sh"
    backend_args = ', "${NONCE}", "/opt/cua-fixture/cua-lost-answer.py"'
export = '''[exports."${SERVICE}"]
type = "http-forward"

[exports."${SERVICE}".cua]
profile = "computer-v1"
point_width = 1280
point_height = 800
operations = ["describe", "capture", "screen_info", "cursor_position", "click", "double_click", "move", "drag", "scroll", "type_text", "press_key", "hotkey"]

[exports."${SERVICE}".cua.backend]
command = "''' + backend_command + '''"
args = ["/home/cua/cua-export/backend.address"''' + backend_args + ''']
workspace = "/home/cua/cua-export"
address_file = "/home/cua/cua-export/backend.address"
env = { PATH = "/usr/local/bin:/usr/bin:/bin", HOME = "/home/cua" }
startup_seconds = 90'''
sys.stdout.write(text[:start] + export + text[end:])
EOF
gexec sudo -u cua /opt/agentuplink/bin/tunnel-exit-node credentials create --config "${GD}/client.toml" --csr-out device.csr >&2
gexec sudo -u cua cat "${GD}/device.csr" >"${S}/device.csr"

# ---- the issuer's step (host): sign the device CSR ---------------------------
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:urn:agent-tunnel:device:%s\n' "${DEVICE}" >"${S}/device-ext.cnf"
openssl x509 -req -in "${S}/device.csr" -CA "${S}/device-ca.pem" -CAkey "${S}/device-ca-key.pem" \
  -CAcreateserial -days 1 -extfile "${S}/device-ext.cnf" -out "${S}/device-cert.pem.tmp" 2>/dev/null
mv "${S}/device-cert.pem.tmp" "${S}/device-cert.pem"

if [ "${CLUSTER_MODE}" = 1 ]; then
  for _ in $(seq 1 300); do
    [ -s "${CLUSTER_READY_PATH}" ] && break
    kill -0 "${CLUSTER_PID}" 2>/dev/null || die "M5 cluster harness exited before ready: $(tail -8 "${WORK}/cluster.log")"
    sleep 0.2
  done
  [ -s "${CLUSTER_READY_PATH}" ] || die "M5 cluster harness did not publish ready endpoints"
  ready_values="$(python3 - "${CLUSTER_READY_PATH}" "${NONCE}" "${CLUSTER_SERVER_CA_PATH}" <<'PY'
import ipaddress, json, os, sys
ready = json.load(open(sys.argv[1]))
if ready.get("schema") != "agentuplink.m5-cua-cluster-ready.v1" or ready.get("run_id") != sys.argv[2]:
    raise SystemExit("M5 cluster ready proof is absent or belongs to another run")
if ready.get("owner_node") != "relay-a" or ready.get("ingress_node") != "relay-b":
    raise SystemExit("M5 cluster owner or ingress identity is invalid")
if ready.get("server_ca_file") != sys.argv[3] or not os.path.isfile(sys.argv[3]):
    raise SystemExit("M5 cluster server CA does not match the fresh harness")
owner = ready.get("owner_device_addr", "").rsplit(":", 1)
ingress = ready.get("ingress_consumer_addr", "").rsplit(":", 1)
if len(owner) != 2 or len(ingress) != 2:
    raise SystemExit("M5 cluster endpoints must bind loopback")
addresses = (ipaddress.ip_address(owner[0]), ipaddress.ip_address(ingress[0]))
if any(not address.is_loopback or not isinstance(address, ipaddress.IPv4Address) for address in addresses):
    raise SystemExit("M5 cluster endpoints must bind IPv4 loopback for the guest forward")
ports = []
for pair in (owner, ingress):
    port = int(pair[1])
    if not 1 <= port <= 65535:
        raise SystemExit("M5 cluster published an invalid port")
    ports.append(port)
print(ports[0])
print(ports[1])
PY
  )"
  ready_count="$(printf '%s\n' "${ready_values}" | wc -l | tr -d ' ')"
  [ "${ready_count}" -eq 2 ] || die "M5 cluster ready endpoint record is incomplete"
  DEVICE_PORT="$(printf '%s\n' "${ready_values}" | sed -n '1p')"
  CONSUMER_PORT="$(printf '%s\n' "${ready_values}" | sed -n '2p')"
  RELAY_PID="${CLUSTER_PID}"
fi
gexec_in sudo -u cua tee "${GD}/device-cert.pem" >/dev/null <"${S}/device-cert.pem"
gexec sudo -u cua /opt/agentuplink/bin/tunnel-exit-node credentials import --config "${GD}/client.toml" \
  --certificate device-cert.pem --server-ca "${GD}/server-ca.pem" >&2

# ---- the operator's steps (host): provision and serve --------------------------
if [ "${CLUSTER_MODE}" = 0 ]; then
  cp "${RECORDS}" "${S}/catalog.toml"
  ( cd "${S}" && "${RELAY_BIN}" provision-catalog --config "${WORK}/relay.toml" --records catalog.toml --dry-run ) >&2
  "${RELAY_BIN}" activate-first-incarnation --config "${WORK}/relay.toml" >&2
  ( cd "${S}" && "${RELAY_BIN}" provision-catalog --config "${WORK}/relay.toml" --records catalog.toml ) >&2
  # The third user has the same issuer, tenant and bearer scope as the
  # others. Only the service grant is absent.
  controller_args=()
  if [ "${M5_CUA_CONTROLLERS:-0}" = 1 ]; then
    tenant="11111111-1111-4111-8111-111111111111"
    peer="44444444-4444-4444-8444-444444444444"
    for subject in trial-peer trial-ungranted; do
      user="${peer}"
      if [ "${subject}" = trial-ungranted ]; then user="55555555-5555-4555-8555-555555555555"; fi
      cat >"${S}/user.toml" <<EOF
[user]
tenant = "${tenant}"
id = "${user}"
display_name = "${subject}"
oidc_subject = "${subject}"
role = "member"
EOF
      ( cd "${S}" && "${RELAY_BIN}" add-user --config "${WORK}/relay.toml" --records user.toml ) >&2
      python3 "${TOOLS}" token "${S}/issuer-key.pem" "${ISSUER}" "${AUDIENCE}" "${subject}" >"${S}/${subject}.token"
    done
    cat >"${S}/grant.toml" <<EOF
[grant]
tenant = "${tenant}"
user = "${peer}"
device = "${DEVICE}"
service = "${SERVICE}"
operations = ["http:invoke"]
EOF
    ( cd "${S}" && "${RELAY_BIN}" set-grant --config "${WORK}/relay.toml" --records grant.toml ) >&2
    controller_args=(--controller-tokens "${S}/trial-peer.token" "${S}/trial-ungranted.token")
  fi
  RUST_LOG=warn "${RELAY_BIN}" serve --config "${WORK}/relay.toml" 2>"${WORK}/relay.log" &
  RELAY_PID=$!
  CLEANUP+=("kill ${RELAY_PID} 2>/dev/null; sleep 1")
  for _ in $(seq 1 100); do grep -q "tunnel-relay listening" "${WORK}/relay.log" && break; kill -0 "${RELAY_PID}" || die "relay exited: $(tail -5 "${WORK}/relay.log")"; sleep 0.2; done
  grep -q "tunnel-relay listening" "${WORK}/relay.log" || die "relay never listened"
fi

# The ownership gate: each relay port has the relay as its ONLY listener.
for port in "${CONSUMER_PORT}" "${DEVICE_PORT}"; do
  owners="$({ lsof -nP -iTCP:"${port}" -sTCP:LISTEN -t 2>/dev/null || true; } | sort -u | tr '\n' ' ')"
  [ "${owners}" = "${RELAY_PID} " ] || die "port ${port} listeners are '${owners}', expected only the relay ${RELAY_PID}"
done
log "relay process ${RELAY_PID} owns consumer 127.0.0.1:${CONSUMER_PORT} and device 127.0.0.1:${DEVICE_PORT}"
start_device_forward() {
  ssh -i "${SSH_STATE}/id_ed25519" -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${S}/known_hosts" \
      -o HostKeyAlgorithms=ssh-ed25519 -o IdentitiesOnly=yes -o LogLevel=ERROR \
      -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -N \
      -R "127.0.0.1:${GUEST_PORT}:127.0.0.1:${DEVICE_PORT}" "admin@${GUEST_IP}" &
  SSH_PID=$!
  CLEANUP+=("kill ${SSH_PID} 2>/dev/null")
  # The guest-side ownership gate: the forwarded port's only listener is sshd.
  owner=""
  for _ in $(seq 1 40); do
    kill -0 "${SSH_PID}" 2>/dev/null || die "ssh reverse forward exited"
    owner="$(gexec sudo ss -Hltnp "sport = :${GUEST_PORT}" 2>/dev/null | grep -o 'users:(("[a-z-]*"' | sort -u | tr '\n' ' ' || true)"
    [ -n "${owner}" ] && break
    sleep 0.5
  done
  case "${owner}" in 'users:(("sshd" '|'users:(("sshd-session" ') ;; *) false;; esac || die "guest port ${GUEST_PORT} listeners are '${owner}', expected only sshd"
  log "guest 127.0.0.1:${GUEST_PORT} forwards to the relay's device listener over SSH"
}
start_device_forward

# ---- connect the device (guest), opted in to Lane B ----------------------------
# Forward only the documented boolean switch into the guest command.
exchange_log=0
if [ "${AGENT_TUNNEL_HTTP_EXCHANGE_LOG:-0}" = 1 ]; then exchange_log=1; fi
start_guest_connector() {
  gexec sudo -u cua bash -c "setsid bash -c 'echo \$\$ >${GD}/client.pid.tmp; mv ${GD}/client.pid.tmp ${GD}/client.pid; exec env AGENT_TUNNEL_HTTP_EXCHANGE_LOG=${exchange_log} AGENT_TUNNEL_CUA_LANE_B=1 TUNNEL_DEADMAN_BIN=/opt/agentuplink/bin/tunnel-deadman /opt/agentuplink/bin/tunnel-exit-node connect --config ${GD}/client.toml --json' >${GD}/connect.log 2>&1 </dev/null &"
  for _ in $(seq 1 100); do
    gexec sudo -u cua grep -q '"ready"' "${GD}/connect.log" 2>/dev/null && break
    sleep 0.3
  done
  gexec sudo -u cua grep -q '"ready"' "${GD}/connect.log" || die "device not ready: $(gexec sudo -u cua tail -5 "${GD}/connect.log")"
  log "device session ready"
}
CLEANUP+=("${TART} exec ${VM} sudo pkill -u cua -f 'tunnel-exit-node connect' 2>/dev/null")
start_guest_connector

run_m5_cancellation() {
  local token_file="$1" consumer_host="$2" ca_file="$3"
  python3 -I -B "${ROOT}/scripts/m5-cua-tunnel-cancel.py" run \
    --consumer-host "${consumer_host}" --consumer-port "${CONSUMER_PORT}" \
    --device "${DEVICE}" --service "${SERVICE}" --ca "${S}/${ca_file}" \
    --token-file "${token_file}" --state "${OUT}/fixture-state-after.json" \
    --out "${OUT}/tunnel-cancel" --nonce "${NONCE}" --tart "${TART}" --vm "${VM}" \
    --address-file /home/cua/cua-export/backend.address
}

# ---- the consumer (host) ---------------------------------------------------------
if [ "${CLUSTER_MODE}" = 1 ]; then
  gexec cat /tmp/cua-fixture/state.json >"${S}/state.json"
  mkdir -p "${OUT}/consumer-first" "${OUT}/consumer-second"
  set +e
  python3 "${TOOLS}" consumer --consumer-host localhost --consumer-port "${CONSUMER_PORT}" \
    --device "${DEVICE}" --service "${SERVICE}" --ca "${S}/server-ca.pem" \
    --token-file "${PRIMARY_TOKEN_FILE}" --state "${S}/state.json" \
    --out "${OUT}/consumer-first" --text "${DEMO_TEXT}" "${controller_args[@]}"
  consumer_exit_first=$?
  set -e
  [ "${consumer_exit_first}" -eq 0 ] || die "first CUA consumer run failed with ${consumer_exit_first}"
  gexec cat /tmp/cua-fixture/state.json >"${OUT}/fixture-state-after-first.json"

  for _ in $(seq 1 600); do
    [ -s "${CLUSTER_ROTATION_PATH}" ] && break
    kill -0 "${CLUSTER_PID}" 2>/dev/null || die "M5 cluster harness exited before rotation proof: $(tail -8 "${WORK}/cluster.log")"
    sleep 0.2
  done
  if [ ! -s "${CLUSTER_ROTATION_PATH}" ]; then
    # Keep only the fixed-format counters from the fixture. The full log
    # remains in the private working directory and is removed on cleanup.
    grep -E '^m5-cluster-progress generation=[0-9]+ rotations=[0-9]+ rotating=(true|false) deferred=(true|false) ingress=[0-9]+ owner=[0-9]+ matched=[0-9]+$' "${WORK}/cluster.log" | tail -3 >&2 || true
    die "M5 cluster fixture did not prove forwarding followed by a committed rotation"
  fi
  python3 "${ROOT}/scripts/m5-cua-cluster.py" validate-rotation "${CLUSTER_ROTATION_PATH}" \
    --run-id "${NONCE}" --run-start-ms "${RUN_STARTED_MS}" >"${OUT}/cluster-rotation-validation.json"

  gexec cat /tmp/cua-fixture/state.json >"${S}/state-second.json"
  set +e
  python3 "${TOOLS}" consumer --consumer-host localhost --consumer-port "${CONSUMER_PORT}" \
    --device "${DEVICE}" --service "${SERVICE}" --ca "${S}/server-ca.pem" \
    --token-file "${PRIMARY_TOKEN_FILE}" --state "${S}/state-second.json" \
    --out "${OUT}/consumer-second" --text "${DEMO_TEXT}" --reset-entry "${controller_args[@]}"
  consumer_exit_second=$?
  set -e
  consumer_exit="${consumer_exit_second}"
  gexec cat /tmp/cua-fixture/state.json >"${OUT}/fixture-state-after.json"
  final_args=()
  if [ "${CANCEL_AFTER_DISPATCH}" = 1 ]; then
    [ "${consumer_exit_second}" -eq 0 ] || die "second consumer failed before cancellation test"
    run_m5_cancellation "${PRIMARY_TOKEN_FILE}" localhost server-ca.pem
  fi
  if [ "${CLUSTER_LOST_ANSWER}" = 1 ]; then
    [ "${consumer_exit_second}" -eq 0 ] || die "second consumer failed before lost-answer test"
    run_m5_lost_answer
    final_args+=(--lost-answer)
  fi
  if [ "${CLUSTER_LEASE_REVOCATION}" = 1 ]; then
    capture_cua_backend_witness "${OUT}/cluster-backend-before.json"
    python3 "${TOOLS}" lease-revocation \
      --consumer-host localhost --consumer-port "${CONSUMER_PORT}" \
      --device "${DEVICE}" --service "${SERVICE}" --ca "${S}/server-ca.pem" \
      --holder-token-file "${REVOCATION_HOLDER_TOKEN_FILE}" \
      --competitor-token-file "${COMPETITOR_TOKEN_FILE}" \
      --request-path "${CLUSTER_LEASE_REVOCATION_REQUEST_PATH}" \
      --signal-path "${CLUSTER_LEASE_REVOCATION_SIGNAL_PATH}" \
      --out "${CLUSTER_LEASE_REVOCATION_PROOF_PATH}" --run-id "${NONCE}" \
      --signal-timeout 15 --max-elapsed-ms 30000 --lease-idle-expiry-ms 300000 \
      >"${OUT}/cluster-lease-revocation-run.json"
    capture_cua_backend_witness "${OUT}/cluster-backend-after.json"
    python3 "${ROOT}/scripts/m5-cua-cluster.py" validate-revocation \
      "${CLUSTER_LEASE_REVOCATION_SIGNAL_PATH}" "${CLUSTER_LEASE_REVOCATION_PROOF_PATH}" \
      "${OUT}/cluster-backend-before.json" "${OUT}/cluster-backend-after.json" \
      --run-id "${NONCE}" --run-start-ms "${RUN_STARTED_MS}" \
      >"${CLUSTER_LEASE_REVOCATION_VALIDATION_PATH}"
    gexec cat /tmp/cua-fixture/state.json >"${OUT}/fixture-state-after-revocation.json"
  fi
  if [ "${OWNER_LOSS}" = 1 ]; then
    [ "${consumer_exit_second}" -eq 0 ] || die "second consumer failed before owner loss"
    run_m5_owner_loss
  fi
  : >"${CLUSTER_STOP_PATH}"
  if wait "${CLUSTER_PID}"; then cluster_exit=0; else cluster_exit=$?; fi
  CLUSTER_PID=""
  [ "${cluster_exit}" -eq 0 ] || die "M5 cluster fixture failed: $(tail -8 "${WORK}/cluster.log")"
  if [ "${OWNER_LOSS}" = 0 ]; then
    python3 "${ROOT}/scripts/m5-cua-cluster.py" validate-final "${CLUSTER_FINAL_PATH}" \
      --rotation-proof "${CLUSTER_ROTATION_PATH}" --run-id "${NONCE}" \
      --run-start-ms "${RUN_STARTED_MS}" ${final_args[@]+"${final_args[@]}"} >"${OUT}/cluster-final-validation.json"
  fi
  if [ "${CLUSTER_LOST_ANSWER}" = 1 ]; then
    verify_m5_lost_answer
  fi
else
  python3 "${TOOLS}" token "${S}/issuer-key.pem" "${ISSUER}" "${AUDIENCE}" "${SUBJECT}" >"${S}/token"
  chmod 600 "${S}/token"
  gexec cat /tmp/cua-fixture/state.json >"${S}/state.json"
  set +e
  python3 "${TOOLS}" consumer --consumer-port "${CONSUMER_PORT}" --device "${DEVICE}" --service "${SERVICE}" \
    --ca "${S}/consumer-ca.pem" --token-file "${S}/token" --state "${S}/state.json" --out "${OUT}" --text "${DEMO_TEXT}" ${controller_args[@]+"${controller_args[@]}"}
  consumer_exit=$?
  set -e
  if [ "${M5_C23_RECOVERY}" = 1 ]; then
    run_m5_c23_recovery /home/cua/cua-export/backend.address
  fi
  sleep 1
  gexec cat /tmp/cua-fixture/state.json >"${OUT}/fixture-state-after.json"
  if [ "${CANCEL_AFTER_DISPATCH}" = 1 ]; then
    [ "${consumer_exit}" -eq 0 ] || die "normal consumer failed before cancellation test"
    run_m5_cancellation "${S}/token" 127.0.0.1 consumer-ca.pem
  fi
  if [ "${PROCESS_LOSS}" = 1 ]; then
    [ "${consumer_exit}" -eq 0 ] || die "normal consumer failed before backend loss test"
    python3 -I -B "${ROOT}/scripts/m5-cua-process-loss.py" \
      --consumer-port "${CONSUMER_PORT}" --device "${DEVICE}" --service "${SERVICE}" \
      --ca "${S}/consumer-ca.pem" --token-file "${S}/token" --state "${OUT}/fixture-state-after.json" \
      --out "${OUT}/process-loss" --nonce "${NONCE}" --tart "${TART}" --vm "${VM}" \
      --address-file /home/cua/cua-export/backend.address --device-pid-file "${GD}/client.pid"
  fi
fi
gexec sudo -u cua cat "${GD}/connect.log" | grep -v '^\s*$' >"${OUT}/connect.log" || true
if [ "${CLUSTER_MODE}" = 1 ]; then
  grep -v 'token\|Bearer' "${WORK}/cluster.log" >"${OUT}/relay.log" || true
else
  grep -v 'token\|Bearer' "${WORK}/relay.log" >"${OUT}/relay.log" || true
fi

# ---- M5-C09a question (1): does held input survive the server? (guest only) ----
# After the demo, with the device stopped: start the pinned server on guest
# loopback, hold the left button and Shift through it, then read the X
# server's own pointer mask and keymap after the HTTP client has gone and
# again after the server is SIGKILLed. Everything runs inside the guest; the
# held input lands on the fixture VM, which is deleted afterwards.
if [ "${M5_CUA_RESIDUE_PROBE:-1}" = 1 ]; then
  log "M5-C09a residue probe (guest-local, native backend)"
  gexec sudo pkill -u cua -f 'tunnel-exit-node connect' 2>/dev/null || true
  sleep 2
  gexec sudo pkill -u cua -f cua-computer-server 2>/dev/null || true
  RPORT=8123
  gexec sudo -u cua setsid bash -c "cua-server-start native ${RPORT} >/tmp/residue-server.log 2>&1 </dev/null &"
  for _ in $(seq 1 60); do gexec curl -s -o /dev/null "http://127.0.0.1:${RPORT}/status" 2>/dev/null && break; sleep 1; done
  xstate() {
    gexec sudo -u cua env DISPLAY=:0 XAUTHORITY=/home/cua/.Xauthority /opt/cua-server/bin/python -c '
import json
from Xlib import X, XK, display
d = display.Display()
mask = d.screen().root.query_pointer().mask
keys = d.query_keymap()
code = d.keysym_to_keycode(XK.string_to_keysym("Shift_L"))
print(json.dumps({"button1_down": bool(mask & X.Button1Mask), "shift_mask": bool(mask & X.ShiftMask),
                  "shift_l_key_down": bool(keys[code // 8] & (1 << (code % 8)))}, sort_keys=True))'
  }
  cmd() { gexec curl -s -X POST -H 'content-type: application/json' --data "$1" "http://127.0.0.1:${RPORT}/cmd"; }
  {
    echo "{\"baseline\": $(xstate),"
    echo " \"mouse_down\": $(cmd '{"command":"mouse_down","params":{"button":"left"}}' | sed -n 's/^data: //p'),"
    echo " \"key_down\": $(cmd '{"command":"key_down","params":{"key":"shift"}}' | sed -n 's/^data: //p'),"
    echo " \"after_client_disconnect\": $(xstate),"
    gexec sudo pkill -KILL -u cua -f cua-computer-server
    sleep 1
    echo " \"after_server_sigkill\": $(xstate),"
    gexec sudo -u cua env DISPLAY=:0 XAUTHORITY=/home/cua/.Xauthority xdotool mouseup 1 keyup shift
    echo " \"after_guest_cleanup\": $(xstate)}"
  } >"${OUT}/residue-probe.json"
  python3 -m json.tool "${OUT}/residue-probe.json" >/dev/null || die "residue probe output is not JSON"
fi

# ---- the verdict, from the application's own state file --------------------------
python3 - "${OUT}" "${DEMO_TEXT}" "${consumer_exit}" "${C23_VERDICT_PATH:-}" "${M5_CUA_CONTROLLERS:-0}" "${CLUSTER_MODE}" "${consumer_exit_first:-${consumer_exit}}" "${CLUSTER_LEASE_REVOCATION}" "${CLUSTER_LOST_ANSWER}" "${CANCEL_AFTER_DISPATCH}" "${PROCESS_LOSS}" "${OWNER_LOSS}" <<'EOF'
import hashlib, json, sys
out, text, consumer_exit = sys.argv[1], sys.argv[2], int(sys.argv[3])
cluster_mode = sys.argv[6] == "1"
lease_revocation_mode = sys.argv[8] == "1"
before = json.load(open(f"{out}/fixture-state-before.json"))
after = json.load(open(f"{out}/fixture-state-after.json"))
if cluster_mode:
    first_state = json.load(open(f"{out}/fixture-state-after-first.json"))
    first = json.load(open(f"{out}/consumer-first/consumer.json"))
    second = json.load(open(f"{out}/consumer-second/consumer.json"))
    consumer = {"first": first, "second": second}
    json.dump(consumer, open(f"{out}/consumer.json", "w"), indent=2, sort_keys=True)
    first_exit = int(sys.argv[7])
    verdict = {
        "consumer_first_exit": first_exit,
        "consumer_second_exit": consumer_exit,
        "clicks_before": before["clicks"],
        "clicks_after_first": first_state["clicks"],
        "clicks_after": after["clicks"],
        "first_click_delta": first_state["clicks"] - before["clicks"],
        "second_click_delta": after["clicks"] - first_state["clicks"],
        "total_click_delta": after["clicks"] - before["clicks"],
        "text_before_chars": len(before["text"]),
        "first_text_matches": first_state["text"] == text,
        "text_matches": after["text"] == text,
        "first_markers_match_fixture": first.get("markers_match_fixture"),
        "second_markers_match_fixture": second.get("markers_match_fixture"),
        "first_unleased_click": first.get("unleased_click"),
        "second_unleased_click": second.get("unleased_click"),
        "first_stale_click": first.get("stale_click"),
        "second_stale_click": second.get("stale_click"),
        "first_post_release_click": first.get("post_release_click"),
        "second_post_release_click": second.get("post_release_click"),
    }
    verdict["ok"] = (first_exit == 0 and consumer_exit == 0
                     and verdict["first_click_delta"] == 1
                     and verdict["second_click_delta"] == 1
                     and verdict["total_click_delta"] == 2
                     and verdict["first_text_matches"]
                     and verdict["text_matches"]
                     and verdict["first_markers_match_fixture"] is True
                     and verdict["second_markers_match_fixture"] is True
                     and verdict["first_unleased_click"] == "lease_not_held"
                     and verdict["second_unleased_click"] == "lease_not_held"
                     and verdict["first_stale_click"] == "capture_superseded"
                     and verdict["second_stale_click"] == "capture_superseded"
                     and verdict["first_post_release_click"] == "lease_not_held"
                     and verdict["second_post_release_click"] == "lease_not_held")
else:
    consumer = json.load(open(f"{out}/consumer.json"))
    verdict = {
        "consumer_exit": consumer_exit,
        "clicks_before": before["clicks"], "clicks_after": after["clicks"],
        "text_before_chars": len(before["text"]),
        "text_matches": after["text"] == text,
        "markers_match_fixture": consumer.get("markers_match_fixture"),
        "unleased_click": consumer.get("unleased_click"),
        "stale_click": consumer.get("stale_click"),
    }
    verdict["ok"] = (consumer_exit == 0 and verdict["clicks_after"] == verdict["clicks_before"] + 1
                     and verdict["text_matches"] and verdict["markers_match_fixture"]
                     and verdict["unleased_click"] == "lease_not_held"
                     and verdict["stale_click"] == "capture_superseded")
if sys.argv[5] == "1":
    if cluster_mode:
        controller_evidence = [
            json.load(open(f"{out}/consumer-first/controllers.json")),
            json.load(open(f"{out}/consumer-second/controllers.json")),
        ]
        verdict["controllers"] = controller_evidence
    else:
        controller_evidence = [json.load(open(f"{out}/controllers.json"))]
        verdict["controllers"] = controller_evidence[0]
    controller_keys = (
        "ok", "holder_warned", "ungranted_identity_confirmed", "peer_can_read",
        "peer_acquire_input_lease_denied", "peer_press_key_denied",
        "ungranted_capture_denied", "ungranted_press_key_denied",
    )
    verdict["ok"] = verdict["ok"] and all(
        all(evidence.get(key) is True for key in controller_keys)
        for evidence in controller_evidence
    )
c23_path = sys.argv[4]
if c23_path:
    with open(c23_path) as recovery_file:
        c23 = json.load(recovery_file)
    verdict["m5_c23_recovery"] = c23
    verdict["ok"] = verdict["ok"] and c23.get("ok") is True
if cluster_mode and sys.argv[12] == "1":
    owner_loss = json.load(open(f"{out}/owner-loss/validation.json"))
    verdict["owner_loss"] = owner_loss
    verdict["ok"] = verdict["ok"] and owner_loss.get("ok") is True
if cluster_mode and sys.argv[12] == "0":
    proof = json.load(open(f"{out}/cluster-final-validation.json"))
    verdict["cluster_proof"] = proof
    verdict["ok"] = verdict["ok"] and proof.get("ok") is True
    if sys.argv[9] == "1":
        lost = json.load(open(f"{out}/lost-answer/validation.json"))
        verdict["lost_answer"] = lost
        verdict["ok"] = (verdict["ok"] and lost.get("ok") is True
                         and bool(proof.get("lost_answer_request_id")))
    if lease_revocation_mode:
        lease_revocation = json.load(open(f"{out}/cluster-lease-revocation-validation.json"))
        after_revocation = json.load(open(f"{out}/fixture-state-after-revocation.json"))
        fixture_unchanged = (after_revocation["clicks"] == after["clicks"]
                             and after_revocation["text"] == after["text"])
        verdict["lease_revocation"] = lease_revocation
        verdict["revocation_subcase_used_no_desktop_actions"] = fixture_unchanged
        verdict["ok"] = verdict["ok"] and lease_revocation.get("ok") is True and fixture_unchanged
if sys.argv[10] == "1":
    cancellation = json.load(open(f"{out}/tunnel-cancel/validation.json"))
    verdict["tunnel_cancellation"] = cancellation
    verdict["ok"] = verdict["ok"] and cancellation.get("ok") is True
if sys.argv[11] == "1":
    process_loss = json.load(open(f"{out}/process-loss/validation.json"))
    verdict["backend_process_loss"] = process_loss
    verdict["ok"] = verdict["ok"] and process_loss.get("ok") is True
json.dump(verdict, open(f"{out}/verdict.json", "w"), indent=2, sort_keys=True)
states_to_redact = [first_state, after] if cluster_mode else [after]
if cluster_mode and lease_revocation_mode:
    states_to_redact.append(after_revocation)
for state in states_to_redact:
    typed = state["text"]
    state["text"] = f"<redacted: {len(typed)} chars, sha256 {hashlib.sha256(typed.encode()).hexdigest()}>"
if cluster_mode:
    json.dump(first_state, open(f"{out}/fixture-state-after-first.json", "w"), sort_keys=True)
json.dump(after, open(f"{out}/fixture-state-after.json", "w"), sort_keys=True)
if cluster_mode and lease_revocation_mode:
    json.dump(after_revocation, open(f"{out}/fixture-state-after-revocation.json", "w"), sort_keys=True)
print("m5-cua-demo verdict: " + json.dumps(verdict, sort_keys=True))
sys.exit(0 if verdict["ok"] else 1)
EOF
log "evidence in ${OUT}"
