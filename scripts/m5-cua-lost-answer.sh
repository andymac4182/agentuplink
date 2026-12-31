#!/usr/bin/env bash
# Sourced by the fresh Linux guest runner. Only the guest can arm the drop.
run_m5_lost_answer() {
  local tool="${ROOT}/scripts/m5-cua-lost-answer.py"
  python3 -I -B "${tool}" prepare --fixture "${OUT}"
  gexec_in sudo -u cua python3 -I -B - "${NONCE}" <<'PY'
import os, re, sys
nonce = sys.argv[1]
if re.fullmatch("[0-9a-f]{12}", nonce) is None:
    raise ValueError("invalid arm id")
base = f"/home/cua/cua-export/backend.address.m5-lost-{nonce}"
if os.path.lexists(base + ".json"):
    raise ValueError("stale guest evidence")
fd = os.open(base + ".arm", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as arm:
    arm.write(nonce + "\n")
PY
  python3 -I -B "${tool}" run --run-id "${NONCE}" --fixture "${OUT}" \
    --cluster-dir "${CLUSTER_DIR}" --consumer-port "${CONSUMER_PORT}" \
    --device "${DEVICE}" --service "${SERVICE}" --ca "${S}/server-ca.pem" \
    --token-file "${PRIMARY_TOKEN_FILE}"
}

verify_m5_lost_answer() {
  # Read the final counters after the cluster stops accepting requests.
  local witness="/home/cua/cua-export/backend.address.m5-lost-${NONCE}"
  gexec sudo -u cua test ! -e "${witness}.arm"
  gexec sudo -u cua cat "${witness}.json" >"${OUT}/lost-answer/backend.json"
  gexec cat /tmp/cua-fixture/state.json >"${S}/state-after-lost.json"
  python3 -I -B "${ROOT}/scripts/m5-cua-lost-answer.py" verify \
    --fixture "${OUT}" --run-id "${NONCE}" --backend "${OUT}/lost-answer/backend.json" \
    --after "${S}/state-after-lost.json" >"${OUT}/lost-answer/validation.json"
}
