#!/usr/bin/env bash
# Offline tests for the rendered enrollment bootstrap.
set -eu
set -o pipefail
umask 077

fail() {
    printf '%s\n' "FAIL: $*" >&2
    exit 1
}

assert_file() {
    [ -f "$1" ] || fail "missing file: $1"
}

assert_contains() {
    local value needle
    value=$1
    needle=$2
    case "$value" in
        *"$needle"*)
            ;;
        *)
            fail "expected '$needle' in '$value'"
            ;;
    esac
}

assert_not_contains() {
    local value needle
    value=$1
    needle=$2
    case "$value" in
        *"$needle"*)
            fail "did not expect '$needle' in '$value'"
            ;;
        *)
            ;;
    esac
}

script_dir=$(CDPATH='' cd "$(dirname "$0")" && pwd -P)
template="$script_dir/enroll.sh.in"
assert_file "$template"
bash_bin=$(command -v bash) || fail 'bash is required'
host_system=$(uname -s)
original_path=$PATH
original_pwd=$(pwd -P)
tmp_parent=${TMPDIR:-/tmp}
work=$(mktemp -d "$tmp_parent/agentuplink-enroll-bootstrap.XXXXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM

mkdir -p "$work/source/bin" "$work/shims"
cat >"$work/source/bin/tunnel-exit-node" <<'SH'
#!/bin/sh
set -eu
arguments=$*
output=
while [ "$#" -gt 0 ]; do
    if [ "$1" = '--out' ]; then
        output=$2
        shift 2
    else
        shift
    fi
done
[ -n "$output" ]
mkdir -p "$output"
printf '%s\n' "$arguments" >"$INVOCATION_MARKER"
printf '%s\n' "$output" >>"$INVOCATION_MARKER"
pwd -P >>"$INVOCATION_MARKER"
SH
chmod 700 "$work/source/bin/tunnel-exit-node"
archive="$work/agentuplink-synthetic.tar.gz"
tar -czf "$archive" -C "$work/source" bin/tunnel-exit-node

cat >"$work/shims/curl" <<'SH'
#!/bin/sh
set -eu
output=
url=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o)
            shift
            output=$1
            ;;
        https://*)
            url=$1
            ;;
    esac
    shift
done
[ -n "$output" ]
[ -n "$url" ]
cp "$SYNTHETIC_ARCHIVE" "$output"
printf '%s\n' "$url" >"$CURL_MARKER"
SH
chmod 700 "$work/shims/curl"

cat >"$work/shims/uname" <<'SH'
#!/bin/sh
set -eu
case "$1" in
    -s) printf '%s\n' "$SYNTHETIC_OS" ;;
    -m) printf '%s\n' "$SYNTHETIC_ARCH" ;;
    *) exit 1 ;;
esac
SH
chmod 700 "$work/shims/uname"

checksum_line=$(shasum -a 256 "$archive")
checksum=$(printf '%s\n' "$checksum_line" | sed 's/[[:space:]].*$//')
checksum_length=$(printf '%s' "$checksum" | wc -c | tr -d ' ')
[ "$checksum_length" -eq 64 ] || fail 'could not calculate synthetic checksum'
release_tag=v0.0.0-main.1.123456abcdef
checks_dir="$work/official-checksums"
mkdir -p "$checks_dir"
for target in aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu; do
    archive_name="agentuplink-$release_tag-$target.tar.gz"
    printf '%s  %s\n' "$checksum" "$archive_name" >"$checks_dir/$archive_name.sha256"
done

render() {
    local output rendered_text
    output=$1
    "$bash_bin" "$script_dir/render-enrollment.sh" demo.agentuplink.dev "$release_tag" "$checks_dir" >"$output"
    chmod 700 "$output"
    rendered_text=$(<"$output")
    if [[ $rendered_text =~ @[A-Z0-9_]+@ ]]; then
        fail "renderer left an unresolved placeholder in $output"
    fi
}

expect_render_failure() {
    local label host tag directory
    label=$1
    host=$2
    tag=$3
    directory=$4
    if "$bash_bin" "$script_dir/render-enrollment.sh" "$host" "$tag" "$directory" \
        >"$work/$label.out" 2>"$work/$label.err"; then
        fail "renderer accepted $label"
    fi
}

missing_checks="$work/missing-checksums"
cp -R "$checks_dir" "$missing_checks"
rm "$missing_checks/agentuplink-$release_tag-aarch64-apple-darwin.tar.gz.sha256"
expect_render_failure missing-checksum demo.agentuplink.dev "$release_tag" "$missing_checks"

malformed_checks="$work/malformed-checksums"
cp -R "$checks_dir" "$malformed_checks"
printf '%s  wrong-archive.tar.gz\n' "$checksum" >"$malformed_checks/agentuplink-$release_tag-x86_64-apple-darwin.tar.gz.sha256"
expect_render_failure malformed-checksum demo.agentuplink.dev "$release_tag" "$malformed_checks"
expect_render_failure invalid-domain bad.example.com "$release_tag" "$checks_dir"
expect_render_failure invalid-tag demo.agentuplink.dev v0.0.0-main.1.bad "$checks_dir"

mode_of() {
    if [ "$host_system" = 'Darwin' ]; then
        stat -f '%Lp' "$1"
    else
        stat -c '%a' "$1"
    fi
}

run_with_terminal() {
    local home rendered policy
    home=$1
    rendered=$2
    policy=$3
    HOME="$home" PATH="$work/shims:$original_path" \
        SYNTHETIC_ARCHIVE="$archive" SYNTHETIC_OS="$scenario_os" \
        SYNTHETIC_ARCH="$scenario_arch" CURL_MARKER="$scenario_curl" \
        INVOCATION_MARKER="$scenario_invocation" \
        "$bash_bin" "$rendered" --key-policy "$policy"
}

check_success() {
    local home rendered expected_target expected_policy curl_url arguments output reported_pwd client count leftover_archive
    home=$1
    rendered=$2
    expected_target=$3
    expected_policy=$4
    assert_file "$scenario_curl"
    assert_file "$scenario_invocation"
    curl_url=$(sed -n '1p' "$scenario_curl")
    assert_contains "$curl_url" "agentuplink-$release_tag-$expected_target.tar.gz"
    arguments=$(sed -n '1p' "$scenario_invocation")
    output=$(sed -n '2p' "$scenario_invocation")
    reported_pwd=$(sed -n '3p' "$scenario_invocation")
    assert_contains "$arguments" 'demo enroll'
    assert_contains "$arguments" 'https://demo.agentuplink.dev'
    assert_contains "$arguments" "--key-policy $expected_policy"
    assert_contains "$arguments" '--out '
    [ "$reported_pwd" = "$original_pwd" ] || fail 'bootstrap changed the working directory'
    [ -d "$output" ] || fail 'demo enroll did not receive a profile output directory'
    case "$output" in
        "$home"/.local/share/agentuplink/*/profile)
            ;;
        *)
            fail "profile escaped the private enrollment directory: $output"
            ;;
    esac
    client=$(find "$home/.local/share/agentuplink" -type f -name tunnel-exit-node -print)
    count=$(printf '%s\n' "$client" | wc -l | tr -d ' ')
    [ "$count" -eq 1 ] || fail 'expected one extracted tunnel-exit-node executable'
    [ -x "$client" ] || fail 'extracted tunnel-exit-node is not executable'
    [ "$client" != "$rendered" ] || fail 'test used the rendered script as the client'
    for leftover_archive in "$home"/.local/share/agentuplink/enroll.*/release.tar.gz; do
        [ ! -f "$leftover_archive" ] || fail 'downloaded archive was not removed'
    done
}

run_success() {
    local label system machine target policy home rendered
    label=$1
    system=$2
    machine=$3
    target=$4
    policy=$5
    home="$work/home-$label"
    mkdir -p "$home"
    rendered="$work/$label.sh"
    render "$rendered"
    scenario_os=$system
    scenario_arch=$machine
    scenario_curl="$work/$label-curl.log"
    scenario_invocation="$work/$label-invocation.log"
    run_with_terminal "$home" "$rendered" "$policy"
    check_success "$home" "$rendered" "$target" "$policy"
}

run_success darwin-arm64 Darwin arm64 aarch64-apple-darwin software
run_success darwin-x86_64 Darwin x86_64 x86_64-apple-darwin prefer-hardware
run_success linux-x86_64 Linux x86_64 x86_64-unknown-linux-gnu require-hardware
run_success linux-aarch64 Linux aarch64 aarch64-unknown-linux-gnu prefer-hardware

pipe_home="$work/home-piped"
mkdir -p "$pipe_home"
pipe_script="$work/piped.sh"
render "$pipe_script"
scenario_os=Darwin
scenario_arch=arm64
scenario_curl="$work/piped-curl.log"
scenario_invocation="$work/piped-invocation.log"
cat "$pipe_script" | HOME="$pipe_home" PATH="$work/shims:$original_path" \
    SYNTHETIC_ARCHIVE="$archive" SYNTHETIC_OS=Darwin SYNTHETIC_ARCH=arm64 \
    CURL_MARKER="$scenario_curl" INVOCATION_MARKER="$scenario_invocation" \
    "$bash_bin" -s -- --key-policy software
check_success "$pipe_home" "$pipe_script" aarch64-apple-darwin software

existing_home="$work/home-existing-root"
mkdir -p "$existing_home/.local/share/agentuplink"
chmod 755 "$existing_home/.local/share/agentuplink"
existing_mode_before=$(mode_of "$existing_home/.local/share/agentuplink")
rendered="$work/existing-root.sh"
render "$rendered"
scenario_os=Darwin
scenario_arch=arm64
scenario_curl="$work/existing-root-curl.log"
scenario_invocation="$work/existing-root-invocation.log"
run_with_terminal "$existing_home" "$rendered" prefer-hardware
existing_mode_after=$(mode_of "$existing_home/.local/share/agentuplink")
[ "$existing_mode_after" = "$existing_mode_before" ] || fail 'bootstrap chmodded an existing storage root'
check_success "$existing_home" "$rendered" aarch64-apple-darwin prefer-hardware

symlink_home="$work/home-symlink-root"
mkdir -p "$symlink_home/.local/share" "$work/outside"
ln -s "$work/outside" "$symlink_home/.local/share/agentuplink"
symlink_script="$work/symlink-root.sh"
render "$symlink_script"
symlink_curl="$work/symlink-root-curl.log"
symlink_invocation="$work/symlink-root-invocation.log"
if HOME="$symlink_home" PATH="$work/shims:$original_path" \
    SYNTHETIC_ARCHIVE="$archive" SYNTHETIC_OS=Darwin SYNTHETIC_ARCH=arm64 \
    CURL_MARKER="$symlink_curl" INVOCATION_MARKER="$symlink_invocation" \
    "$bash_bin" "$symlink_script" >"$work/symlink-root.log" 2>&1; then
    fail 'symlinked storage root was accepted'
fi
[ ! -f "$symlink_curl" ] || fail 'symlinked storage root contacted curl'
[ ! -f "$symlink_invocation" ] || fail 'symlinked storage root executed tunnel-exit-node'

bad_hash="$work/bad-hash.sh"
render "$bad_hash"
wrong_archive="$work/wrong-archive.tar.gz"
cp "$archive" "$wrong_archive"
printf '%s' x >>"$wrong_archive"
bad_home="$work/home-bad-hash"
mkdir -p "$bad_home"
bad_curl="$work/bad-hash-curl.log"
bad_invocation="$work/bad-hash-invocation.log"
if HOME="$bad_home" PATH="$work/shims:$original_path" \
    SYNTHETIC_ARCHIVE="$wrong_archive" SYNTHETIC_OS=Darwin SYNTHETIC_ARCH=arm64 \
    CURL_MARKER="$bad_curl" INVOCATION_MARKER="$bad_invocation" \
    "$bash_bin" "$bad_hash" >"$work/bad-hash.log" 2>&1; then
    fail 'wrong checksum was accepted'
fi
[ ! -f "$bad_invocation" ] || fail 'wrong checksum executed tunnel-exit-node'

unsupported="$work/unsupported.sh"
render "$unsupported"
unsupported_home="$work/home-unsupported"
mkdir -p "$unsupported_home"
unsupported_curl="$work/unsupported-curl.log"
unsupported_invocation="$work/unsupported-invocation.log"
if HOME="$unsupported_home" PATH="$work/shims:$original_path" \
    SYNTHETIC_ARCHIVE="$archive" SYNTHETIC_OS=FreeBSD SYNTHETIC_ARCH=sparc64 \
    CURL_MARKER="$unsupported_curl" INVOCATION_MARKER="$unsupported_invocation" \
    "$bash_bin" "$unsupported" >"$work/unsupported.log" 2>&1; then
    fail 'unsupported platform was accepted'
fi
[ ! -f "$unsupported_curl" ] || fail 'unsupported platform contacted curl'
[ ! -f "$unsupported_invocation" ] || fail 'unsupported platform executed tunnel-exit-node'

invalid_policy="$work/invalid-policy.sh"
render "$invalid_policy"
invalid_home="$work/home-invalid-policy"
mkdir -p "$invalid_home"
invalid_curl="$work/invalid-policy-curl.log"
invalid_invocation="$work/invalid-policy-invocation.log"
if HOME="$invalid_home" PATH="$work/shims:$original_path" \
    SYNTHETIC_ARCHIVE="$archive" SYNTHETIC_OS=Darwin SYNTHETIC_ARCH=arm64 \
    CURL_MARKER="$invalid_curl" INVOCATION_MARKER="$invalid_invocation" \
    "$bash_bin" "$invalid_policy" --key-policy no-such-policy >"$work/invalid-policy.log" 2>&1; then
    fail 'unsupported key policy was accepted'
fi
[ ! -f "$invalid_curl" ] || fail 'invalid key policy contacted curl'

truncated="$work/truncated.sh"
rendered="$work/truncated-source.sh"
render "$rendered"
sed '$d' "$rendered" >"$truncated"
truncated_home="$work/home-truncated"
mkdir -p "$truncated_home"
truncated_curl="$work/truncated-curl.log"
truncated_invocation="$work/truncated-invocation.log"
if HOME="$truncated_home" PATH="$work/shims:$original_path" \
    SYNTHETIC_ARCHIVE="$archive" SYNTHETIC_OS=Darwin SYNTHETIC_ARCH=arm64 \
    CURL_MARKER="$truncated_curl" INVOCATION_MARKER="$truncated_invocation" \
    "$bash_bin" "$truncated" >"$work/truncated.log" 2>&1; then
    fail 'truncated bootstrap unexpectedly parsed successfully'
fi
[ ! -f "$truncated_curl" ] || fail 'truncated bootstrap ran the installer'
[ ! -f "$truncated_invocation" ] || fail 'truncated bootstrap ran tunnel-exit-node'

printf '%s\n' 'PASS offline enrollment bootstrap tests: four targets, checksum refusal, unsupported platform, policy refusal, and truncation safety'
