#!/usr/bin/env bash
# The consumer and the Rust harness must use the same per-run coordination files.
# This helper sets shell variables for the demo and exports only the harness inputs.
m5_cua_cluster_paths() {
  CLUSTER_SETUP_PATH="${CLUSTER_DIR}/setup.json"
  CLUSTER_READY_PATH="${CLUSTER_DIR}/ready.json"
  CLUSTER_ROTATION_PATH="${OUT}/cluster-rotation-proof.json"
  CLUSTER_FINAL_PATH="${OUT}/cluster-final-proof.json"
  CLUSTER_STOP_PATH="${CLUSTER_DIR}/stop"
  CLUSTER_SERVER_CA_PATH="${S}/server-ca.pem"
  export M5_CUA_CLUSTER_RUN_ID="${NONCE}"
  export M5_CUA_CLUSTER_DIR="${CLUSTER_DIR}"
  export M5_CUA_CLUSTER_SETUP_PATH="${CLUSTER_SETUP_PATH}"
  export M5_CUA_CLUSTER_READY_PATH="${CLUSTER_READY_PATH}"
  export M5_CUA_CLUSTER_ROTATION_PATH="${CLUSTER_ROTATION_PATH}"
  export M5_CUA_CLUSTER_FINAL_PATH="${CLUSTER_FINAL_PATH}"
  export M5_CUA_CLUSTER_STOP_PATH="${CLUSTER_STOP_PATH}"
  export M5_CUA_CLUSTER_DEVICE_CA_PATH="${S}/device-ca.pem"
  export M5_CUA_CLUSTER_DEVICE_CERT_PATH="${S}/device-cert.pem"
  export M5_CUA_CLUSTER_SERVER_CA_PATH="${CLUSTER_SERVER_CA_PATH}"
  if [ "${CLUSTER_LEASE_REVOCATION}" = 1 ]; then
    CLUSTER_LEASE_REVOCATION_REQUEST_PATH="${CLUSTER_DIR}/lease-revocation-request.json"
    CLUSTER_LEASE_REVOCATION_SIGNAL_PATH="${OUT}/cluster-lease-revocation-signal.json"
    CLUSTER_LEASE_REVOCATION_PROOF_PATH="${OUT}/cluster-lease-revocation-consumer.json"
    CLUSTER_LEASE_REVOCATION_VALIDATION_PATH="${OUT}/cluster-lease-revocation-validation.json"
    export M5_CUA_CLUSTER_LEASE_REVOCATION=1
    export M5_CUA_CLUSTER_LEASE_REVOCATION_REQUEST_PATH="${CLUSTER_LEASE_REVOCATION_REQUEST_PATH}"
    export M5_CUA_CLUSTER_LEASE_REVOCATION_SIGNAL_PATH="${CLUSTER_LEASE_REVOCATION_SIGNAL_PATH}"
  fi
}
