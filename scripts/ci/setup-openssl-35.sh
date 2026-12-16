#!/usr/bin/env bash
# Bootstrap the pinned OpenSSL LTS source build for direct ML-DSA fixtures.
#
# The source and checksum are published by OpenSSL at:
# https://www.openssl.org/source/
# https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz.sha256
# This deliberately installs under RUNNER_TEMP and only appends that bin dir
# to GITHUB_PATH. It never replaces the runner's system OpenSSL.

set -euo pipefail

readonly OPENSSL_VERSION='3.5.10'
runner_temp=${RUNNER_TEMP:-}
github_path=${GITHUB_PATH:-}
if [[ -z "$runner_temp" || -z "$github_path" ]]; then
  echo 'RUNNER_TEMP and GITHUB_PATH must be provided by GitHub Actions' >&2
  exit 2
fi

prefix="$runner_temp/agent-uplink-openssl/$OPENSSL_VERSION"

for command_name in curl grep make nproc perl sha256sum tar; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "required build tool is missing: $command_name" >&2
    exit 2
  fi
done

validate_install() {
  local openssl="$prefix/bin/openssl"
  local check_dir

  [[ -x "$openssl" && -f "$prefix/lib/libssl.so.3" && -f "$prefix/ssl/redis.cnf" ]] || return 1
  "$openssl" version | grep -Eq "^OpenSSL ${OPENSSL_VERSION}([[:space:]]|$)" || return 1

  check_dir=$(mktemp -d "$runner_temp/agent-uplink-openssl-check.XXXXXX")
  if ! "$openssl" req -new -newkey ML-DSA-65 -nodes \
      -subj '/CN=agent-uplink-openssl-bootstrap-check' \
      -keyout "$check_dir/key.pem" -out "$check_dir/request.pem" \
      >/dev/null 2>&1; then
    rm -rf -- "$check_dir"
    return 1
  fi
  rm -rf -- "$check_dir"
}

publish_path() {
  if ! grep -Fxq "$prefix/bin" "$github_path" 2>/dev/null; then
    printf '%s\n' "$prefix/bin" >> "$github_path"
  fi
  export PATH="$prefix/bin:$PATH"
  echo "OpenSSL $OPENSSL_VERSION ready at $prefix with ML-DSA-65 support"
}

if validate_install; then
  publish_path
  exit 0
fi

# The path is derived from RUNNER_TEMP and is therefore safe to replace. A
# failed or interrupted cache entry must not be allowed to masquerade as a
# verified toolchain.
rm -rf -- "$prefix"
jobs=$(nproc)
if (( jobs > 4 )); then
  jobs=4
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
bash "$root/deploy/aws/build-openssl.sh" "$prefix" "$jobs"

if ! validate_install; then
  echo "OpenSSL $OPENSSL_VERSION failed the ML-DSA-65 verification" >&2
  exit 1
fi
publish_path
