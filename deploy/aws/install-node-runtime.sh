#!/bin/sh
# Dedicated ARM64 runtime for the demo. Do not replace the host's system Node.
set -eu
umask 077
test "$(id -u)" = 0
test "$(uname -m)" = aarch64
version=v26.15.0
digest=7fee839b2ac4e5f1ed4cf56c2e484b317e9ca8e06b7829fa10ba465a98251e67
root=/opt/agentuplink/runtime
install -d -m 755 -o root -g root "$root"
tmp=$(mktemp -d "$root/.node.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
archive=node-$version-linux-arm64
curl --proto '=https' --tlsv1.3 --retry 2 --connect-timeout 15 --max-time 120 \
    --fail --silent --show-error --output "$tmp/node.tar.gz" \
    "https://nodejs.org/dist/$version/$archive.tar.gz"
printf '%s  %s\n' "$digest" "$tmp/node.tar.gz" | sha256sum --check --status
tar -xzf "$tmp/node.tar.gz" -C "$tmp" --no-same-owner --no-same-permissions \
    "$archive/bin/node" "$archive/LICENSE"
bin="$tmp/$archive/bin/node"
test "$("$bin" --version)" = "$version"
"$bin" -e 'require("node:tls").createSecureContext({minVersion:"TLSv1.3",ecdhCurve:"X25519MLKEM768:X25519:prime256v1"})'
install -m 644 "$tmp/$archive/LICENSE" "$root/NODE-LICENSE"
install -m 755 "$bin" "$tmp/node"
mv -f "$tmp/node" "$root/node"
echo 'demo TLS runtime ready'
