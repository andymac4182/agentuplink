#!/usr/bin/env bash
# Sourced by the fresh guest demo. Relay and guest processes belong to this run.

run_m5_owner_loss() {
  local owner_out="${OUT}/owner-loss" client_status replacement_port
  python3 -I -B "${ROOT}/scripts/m5-cua-owner-loss.py" run \
    --consumer-port "${CONSUMER_PORT}" --device "${DEVICE}" --service "${SERVICE}" \
    --ca "${S}/server-ca.pem" --token-file "${PRIMARY_TOKEN_FILE}" \
    --state "${OUT}/fixture-state-after.json" --out "${owner_out}" \
    --nonce "${NONCE}" --tart "${TART}" --vm "${VM}" \
    --address-file /home/cua/cua-export/backend.address \
    --cluster-dir "${CLUSTER_DIR}" --route "${CLUSTER_FINAL_PATH}" &
  local client_pid=$!
  CLEANUP+=("kill $(printf %q "${client_pid}") 2>/dev/null || true")
  for _ in $(seq 1 300); do
    [ ! -s "${owner_out}/client-fault.json" ] || break
    kill -0 "${CLUSTER_PID}" 2>/dev/null || die "owner-loss cluster exited before the fault receipt"
    kill -0 "${client_pid}" 2>/dev/null || die "owner-loss client exited before the fault receipt"
    sleep 0.1
  done
  [ -s "${owner_out}/client-fault.json" ] || die "owner-loss client did not observe the gateway outcome"
  replacement_port="$(python3 -I -B - "${CLUSTER_DIR}/owner-loss-stopped.json" "${NONCE}" <<'PY'
import ipaddress, json, sys
proof = json.load(open(sys.argv[1]))
assert proof["run_id"] == sys.argv[2] and proof["stopped_owner"] == "relay-a"
host, _, port = proof["replacement_device_addr"].rpartition(":")
assert ipaddress.ip_address(host).is_loopback and host == "127.0.0.1"
assert 0 < int(port) < 65536
print(int(port))
PY
)"
  gexec_in sudo -u cua python3 -I -B - "${GD}" <<'PY'
from pathlib import Path
import os, signal, sys, time

root = Path(sys.argv[1])
pid = int((root / "client.pid").read_text())
argv_path = Path(f"/proc/{pid}/cmdline")
expected = [b"/opt/agentuplink/bin/tunnel-exit-node", b"connect", b"--config",
            str(root / "client.toml").encode()]
try:
    argv = argv_path.read_bytes().split(b"\0")
except FileNotFoundError:
    argv = []
if argv:
    assert argv[:4] == expected, "guest connector PID no longer identifies this fixture"
    os.kill(pid, signal.SIGTERM)
    for _ in range(80):
        try:
            current = argv_path.read_bytes().split(b"\0")
        except FileNotFoundError:
            break
        if current[:4] != expected:
            break
        time.sleep(0.1)
    else:
        raise TimeoutError("fixture connector did not stop")
PY
  DEVICE_PORT="${replacement_port}"
  GUEST_PORT="$(gexec python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
  start_device_forward
  gexec_in sudo -u cua python3 -I -B - "${GD}" "${GUEST_PORT}" <<'PY'
from pathlib import Path
import re, sys

config = Path(sys.argv[1]) / "client.toml"
port = int(sys.argv[2])
assert 0 < port < 65536
source = config.read_text()
source, count = re.subn(r"(?m)^relay_url = .*", f'relay_url = "wss://localhost:{port}/v1/tunnel/control"', source)
assert count == 1
source, commands = re.subn(r'(?m)^command = "/opt/cua-fixture/cua-cancel-supervised.sh"$',
                          'command = "/opt/cua-fixture/cua-backend-supervised.sh"', source)
source, arguments = re.subn(r'(?m)^args = \["/home/cua/cua-export/backend.address", .*\]$',
                           'args = ["/home/cua/cua-export/backend-replacement.address"]', source)
source, addresses = re.subn(r'(?m)^address_file = "/home/cua/cua-export/backend.address"$',
                           'address_file = "/home/cua/cua-export/backend-replacement.address"', source)
assert commands == arguments == addresses == 1
config.write_text(source)
PY
  start_guest_connector
  if wait "${client_pid}"; then client_status=0; else client_status=$?; fi
  [ "${client_status}" -eq 0 ] || die "owner-loss recovery client exited with ${client_status}"
}
