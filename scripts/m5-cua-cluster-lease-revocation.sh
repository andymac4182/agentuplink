#!/usr/bin/env bash
# Opt-in M5-C05 lease revocation subcase over the production M7 relay cluster.
# The inner runner creates and destroys a fresh disposable CUA guest.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HARNESS_BIN="${M5_CUA_CLUSTER_HARNESS_BIN:-${ROOT}/target/debug/tunnel-test-harness}"
[ -x "${HARNESS_BIN}" ] || {
  echo "m5-cua-cluster-lease-revocation: build tunnel-test-harness with the repository mbx Cargo shim first" >&2
  exit 1
}

export M5_CUA_CLUSTER_MODE=1
export M5_CUA_CLUSTER_HARNESS_BIN="${HARNESS_BIN}"
export M5_CUA_CONTROLLERS=1
export M5_CUA_CLUSTER_LEASE_REVOCATION=1
export M5_CUA_RESIDUE_PROBE=0
exec "${ROOT}/scripts/m5-cua-demo.sh" "$@"
