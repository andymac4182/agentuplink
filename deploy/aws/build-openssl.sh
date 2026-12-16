#!/usr/bin/env bash
# Build a private Linux OpenSSL for redis-server, its probes, and the demo PKI.
# Never put these libraries on the system loader path. CI uses the same build.
set -euo pipefail
umask 022
readonly version=3.5.10
readonly sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
readonly prefix=${1:?absolute installation directory required}
readonly jobs=${2:-1}
[[ $prefix =~ ^/[a-zA-Z0-9_./-]+$ && $prefix != / && $jobs =~ ^[1-4]$ ]]
[[ ! -e "$prefix" && ! -L "$prefix" ]] || { echo 'OpenSSL installation must be fresh' >&2; exit 2; }
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
archive="$build/openssl-$version.tar.gz"
if [[ -n ${OPENSSL_SOURCE_ARCHIVE:-} ]]; then
  cp -- "$OPENSSL_SOURCE_ARCHIVE" "$archive"
else
  curl --fail --silent --show-error --location --retry 3 \
    --connect-timeout 20 --max-time 300 --proto '=https' --proto-redir '=https' \
    "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz" \
    --output "$archive"
fi
printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check --status -
tar --extract --gzip --file "$archive" --directory "$build" --no-same-owner
cd "$build/openssl-$version"
./Configure --prefix="$prefix" --libdir=lib --openssldir="$prefix/ssl" \
  shared no-tests "-Wl,-rpath,$prefix/lib"
make -j"$jobs"
make install_sw install_ssldirs
install -m 644 LICENSE.txt "$prefix/LICENSE.txt"
"$prefix/bin/openssl" version | grep -F "OpenSSL $version "
"$prefix/bin/openssl" list -tls-signature-algorithms | grep -Fi mldsa65 >/dev/null
"$prefix/bin/openssl" list -tls-groups | grep -Fi X25519MLKEM768 >/dev/null
# Only the local demo Redis listener loads this file. Its mTLS clients include
# the Rust relay, redis-cli and the offline migration and acceptance tools.
cat >"$prefix/ssl/redis.cnf" <<'EOF'
openssl_conf = app_conf
config_diagnostics = 1
[app_conf]
ssl_conf = tls
[tls]
system_default = private_redis
[private_redis]
MinProtocol = TLSv1.3
Groups = X25519MLKEM768
SignatureAlgorithms = mldsa65
EOF
