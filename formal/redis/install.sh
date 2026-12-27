#!/bin/sh
# Install only in a new, private directory. Never run an installer from PATH
# that persists a default toolchain or changes a user's shell startup files.
set -eu
umask 077
case "${1:-}" in
    /*) tools=$1 ;;
    *) echo "usage: sh formal/redis/install.sh /absolute/new/tools-directory" >&2; exit 2 ;;
esac
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)
        host=aarch64-apple-darwin
        lean=darwin_aarch64
        kani_hash=88de8afd40f652852bf5062621d5f0d71a9f2bac3fc70e40a2372ac96ad3eaeb
        lean_hash=84b21a78dc2d3b08b235178faeee4da5c650dad5a9fcafb121022a697d6c56e2 ;;
    Darwin-x86_64)
        host=x86_64-apple-darwin
        lean=darwin
        kani_hash=bb73f4dab831f084005f80713c8946caf34c105a203f035dc25b774911b4f0ec
        lean_hash=764bc42a7e0dfa5af641c97e048a89fba94d1489afd6c3ed7b0134261723adc0 ;;
    Linux-x86_64)
        host=x86_64-unknown-linux-gnu
        lean=linux
        kani_hash=1e1085ea784c153027bc0160b37fc530efbebad31751158f2a8063684de23e35
        lean_hash=85097a4d659fe388193a5efb0c413b880e101f1290cc41d00eb60847b18f064e ;;
    *) echo "No pinned pair of binary distributions for this host" >&2; exit 1 ;;
esac
for tool in curl rustup shasum tar zstd; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
mkdir "$tools"
cd "$tools"
# Allow 5 GiB of headroom for downloads, expansion and small builds.
test "$(df -Pk . | awk 'END {print $4}')" -gt 11534336 || {
    echo "Need 11 GiB available (including 6 GiB to leave free)" >&2
    exit 1
}
export RUSTUP_HOME="$tools/rustup" CARGO_HOME="$tools/cargo" TMPDIR="$tools/tmp"
mkdir "$TMPDIR"
fetch() {
    curl --proto '=https' --proto-redir '=https' --retry 3 -fsSL "$1" -o "$2"
    printf '%s  %s\n' "$3" "$2" | shasum -a 256 -c -
}

kani='kani-0.69.0'
fetch "https://github.com/model-checking/kani/releases/download/$kani/$kani-$host.tar.gz" kani.tar.gz "$kani_hash"
tar -xzf kani.tar.gz
rm kani.tar.gz
export RUSTUP_TOOLCHAIN=beta-2026-12-22
test "$(cat "$kani/rust-toolchain-version")" = "$RUSTUP_TOOLCHAIN-$host"
rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --no-self-update
sysroot=$(rustc --print sysroot)
test "$(rustc --version)" = "$(cat "$kani/rustc-version")"
ln -s "$sysroot" "$kani/runtime"
# Kani invokes toolchain/bin/cargo itself and has no --locked option.
# Keep rustup's files untouched, including the isolated installation.
mkdir -p "$kani/toolchain/bin"
ln -s "$sysroot/lib" "$kani/toolchain/lib"
ln -s "$sysroot/bin/rustc" "$kani/toolchain/bin/rustc"
cat > "$kani/toolchain/bin/cargo" <<'WRAPPER'
#!/bin/sh
set -eu
case "$1" in
    metadata|pkgid|rustc|build) exec "$(dirname "$0")/../../runtime/bin/cargo" --locked "$@" ;;
    *) echo "Unexpected Cargo invocation by Kani" >&2; exit 1 ;;
esac
WRAPPER
chmod +x "$kani/toolchain/bin/cargo"
PATH="$tools/$kani/bin:$PATH" "$kani/bin/kani-driver" --version

release=lean-4.22.0-$lean
fetch "https://github.com/leanprover/lean4/releases/download/v4.22.0/$release.tar.zst" lean.tar.zst "$lean_hash"
zstd -dc lean.tar.zst | tar --exclude='*.a' --exclude='*.ilean' --exclude='*/src/*' --exclude='*/include/*' -xf -
rm lean.tar.zst
ln -s "$release" lean
lean/bin/lean --version
