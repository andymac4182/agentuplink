#!/usr/bin/env bash
# Build one Linux image from one already-extracted release archive.
#
# The caller must first verify the archive and its sidecar checksum with
# scripts/verify_release_archive.py. This script performs a second narrow
# boundary check and copies only the selected regular executable into a
# temporary Docker context. It never sends the repository, release docs,
# credentials or an unselected binary to Docker.
#
# A release workflow can build the two verified archives separately with
# --push, then create one multi-architecture manifest with
# `docker buildx imagetools create --tag FINAL IMAGE_AMD64 IMAGE_ARM64`.
# No registry operation is performed unless --push is explicitly supplied.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage: build-release-image.sh --component relay|exit-node --release-dir DIR \
  --tag IMAGE [--platform linux/amd64|linux/arm64] [--load|--push]

DIR is the unpacked archive that has already passed
scripts/verify_release_archive.py. It must contain release.json and bin/.
EOF
}

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
component=""
release_dir=""
tag=""
platform=""
output="load"

while (($#)); do
  case "$1" in
    --component)
      (($# >= 2)) || { usage; exit 2; }
      component=$2
      shift 2
      ;;
    --release-dir)
      (($# >= 2)) || { usage; exit 2; }
      release_dir=$2
      shift 2
      ;;
    --tag)
      (($# >= 2)) || { usage; exit 2; }
      tag=$2
      shift 2
      ;;
    --platform)
      (($# >= 2)) || { usage; exit 2; }
      platform=$2
      shift 2
      ;;
    --load)
      output="load"
      shift
      ;;
    --push)
      output="push"
      shift
      ;;
    -h|--help)
      usage >&1
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage
      exit 2
      ;;
  esac
done

case "$component" in
  relay)
    binary=tunnel-relay
    image_dir="$script_dir/relay"
    ;;
  exit-node)
    binary=tunnel-exit-node
    image_dir="$script_dir/exit-node"
    ;;
  *)
    echo "--component must be relay or exit-node" >&2
    usage
    exit 2
    ;;
esac

[[ -n "$release_dir" && -d "$release_dir" ]] || {
  echo "--release-dir must name an extracted release directory" >&2
  exit 2
}
[[ -n "$tag" ]] || { echo "--tag is required" >&2; exit 2; }
command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }
docker buildx version >/dev/null || { echo "docker buildx is required" >&2; exit 2; }

binary_path="$release_dir/bin/$binary"
release_json="$release_dir/release.json"
[[ -f "$release_json" && ! -L "$release_json" ]] || {
  echo "missing non-symlink release.json in $release_dir" >&2
  exit 1
}
[[ -f "$binary_path" && ! -L "$binary_path" && -x "$binary_path" ]] || {
  echo "missing executable, or symlink, for $binary in $release_dir/bin" >&2
  exit 1
}

metadata=$(
  python3 - "$release_json" "$platform" <<'PY'
import json
import pathlib
import re
import sys

path = pathlib.Path(sys.argv[1])
requested = sys.argv[2]
data = json.loads(path.read_text())
target = data.get("target")
expected = {
    "x86_64-unknown-linux-gnu": "linux/amd64",
    "aarch64-unknown-linux-gnu": "linux/arm64",
}.get(target)
if expected is None:
    raise SystemExit(f"release target is not a supported Linux image target: {target!r}")
if requested and requested != expected:
    raise SystemExit(f"release target {target!r} requires {expected}, not {requested}")
source_sha = data.get("sourceSha")
if not isinstance(source_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", source_sha):
    raise SystemExit("release.json sourceSha is not a full lowercase commit SHA")
version = data.get("version")
if not isinstance(version, str) or not version:
    raise SystemExit("release.json version is missing")
if not isinstance(data.get("ciRun"), (str, int)):
    raise SystemExit("release.json ciRun is missing")
print(expected)
print(version)
print(source_sha)
PY
)
# Keep this compatible with the Bash 3.2 shipped by older macOS runners; the
# release workflow itself still runs on Linux, but this helper is intentionally
# usable from a developer workstation as well.
platform=$(printf '%s\n' "$metadata" | sed -n '1p')
version=$(printf '%s\n' "$metadata" | sed -n '2p')
revision=$(printf '%s\n' "$metadata" | sed -n '3p')

context=$(mktemp -d "${TMPDIR:-/tmp}/agentuplink-release-image.XXXXXX")
cleanup() {
  rm -rf "$context"
}
trap cleanup EXIT
mkdir -m 755 "$context/bin"
install -m 0555 "$binary_path" "$context/bin/$binary"
cp "$image_dir/Dockerfile" "$context/Dockerfile"
cp "$image_dir/Dockerfile.dockerignore" "$context/Dockerfile.dockerignore"

build=(
  docker buildx build
  --platform "$platform"
  --file "$context/Dockerfile"
  --tag "$tag"
  --build-arg "VERSION=$version"
  --build-arg "REVISION=$revision"
)
if [[ "$output" == push ]]; then
  build+=(--push)
else
  build+=(--load)
fi
build+=("$context")

printf 'building %s for %s from target %s (source %s)\n' \
  "$tag" "$platform" "$(basename "$release_dir")" "$revision"
"${build[@]}"

if [[ "$output" == load ]]; then
  docker image inspect "$tag" >/dev/null
  printf 'loaded %s\n' "$tag"
else
  printf 'pushed %s\n' "$tag"
fi
