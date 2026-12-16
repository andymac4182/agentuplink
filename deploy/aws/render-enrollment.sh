#!/usr/bin/env bash
# Run on the trusted operator machine with the GitHub-attested checksum
# files for one release. Write the resulting public script to stdout.
set -euo pipefail

fail() { printf '%s\n' "enrollment launcher: $*" >&2; exit 1; }
[[ $# == 3 ]] || fail 'expected HOST RELEASE_TAG VERIFIED_CHECKSUM_DIRECTORY'
host=$1
tag=$2
checks=$3
[[ $host =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+agentuplink\.dev$ && ${#host} -le 245 ]] || fail 'invalid demo hostname'
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+-main\.[1-9][0-9]*\.[a-f0-9]{12}$ ]] || fail 'invalid release tag'
base=$(cd "$(dirname "$0")" && pwd)
script=$(<"$base/enroll.sh.in")
script=${script//@DEMO_DOMAIN@/$host}
script=${script//@RELEASE_TAG@/$tag}
for target in aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu; do
    archive=agentuplink-$tag-$target.tar.gz
    checksum=$checks/$archive.sha256
    [[ -f $checksum && ! -L $checksum ]] || fail "missing attested checksum for $target"
    line=$(<"$checksum")
    digest=${line%% *}
    [[ $digest =~ ^[a-f0-9]{64}$ && $line == "$digest  $archive" ]] || fail "invalid checksum for $target"
    field=$(printf '%s' "$target" | LC_ALL=C tr 'a-z-' 'A-Z_')
    token="@SHA256_${field}@"
    [[ $script == *"$token"* ]] || fail "missing template placeholder for $target"
    script=${script//"$token"/$digest}
done
[[ ! $script =~ @[A-Z0-9_]+@ ]] || fail 'unresolved template placeholder'
bash -n <<< "$script"
printf '%s\n' "$script"
