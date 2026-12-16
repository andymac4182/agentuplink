#!/usr/bin/env bash
# Ubuntu 24.04's redis-server is linked against libssl.so.3. Give only the
# demo's catalog service a private build of that ABI. Keep the OS TLS stack.
set -euo pipefail
umask 077
[[ $(id -u) == 0 && $(uname -m) == aarch64 ]]
root=/opt/agentuplink/runtime
prefix=$root/openssl-3.5.10
src=$(cd "$(dirname "$0")" && pwd)
install -d -o root -g root -m 755 "$root"
if [[ ! -e "$prefix" && ! -L "$prefix" ]]; then
    for tool in gcc make perl curl; do
        command -v "$tool" >/dev/null || { echo "missing build tool: $tool" >&2; exit 2; }
    done
    # A single low-priority compiler keeps memory use bounded on t4g.micro.
    nice -n 15 bash "$src/build-openssl.sh" "$prefix" 1
fi
[[ ! -L "$prefix" && -s "$prefix/ssl/redis.cnf" ]]
[[ $(stat -c '%u:%g:%a' "$prefix") == 0:0:755 ]]
"$prefix/bin/openssl" version | grep -F 'OpenSSL 3.5.10 ' >/dev/null
for tool in /usr/bin/redis-server /usr/bin/redis-cli; do
    linked=$(LD_LIBRARY_PATH="$prefix/lib" ldd "$tool")
    grep -Fq "libssl.so.3 => $prefix/lib/libssl.so.3" <<<"$linked"
    grep -Fq "libcrypto.so.3 => $prefix/lib/libcrypto.so.3" <<<"$linked"
done
LD_LIBRARY_PATH="$prefix/lib" python3 -I -B -c 'import ssl; assert ssl.OPENSSL_VERSION.startswith("OpenSSL 3.5.10 ")'
OPENSSL_CONF="$prefix/ssl/redis.cnf" "$prefix/bin/openssl" list -tls-groups | grep -Fi X25519MLKEM768 >/dev/null
echo 'demo private redis tls runtime ready'
