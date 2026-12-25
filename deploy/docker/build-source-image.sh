#!/usr/bin/env bash
# Build a local runtime image from source without using the repository itself as
# a Docker context. The temporary context contains only Cargo manifests,
# patched/vendor crates and the Rust source needed by the selected package.
# The compiler stage is pinned to Rust 1.100.1 and is discarded.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage: build-source-image.sh --component relay|exit-node|packet-test --tag IMAGE \
  [--platform linux/amd64|linux/arm64]

The result is loaded into the local Docker image store. This is a development
path; release CI must use an extracted and verified release archive instead.
The packet-test target includes local load tools and is only for isolated tests.
EOF
}

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$script_dir/../.." && pwd)
component=""
tag=""
platform=""

while (($#)); do
  case "$1" in
    --component)
      (($# >= 2)) || { usage; exit 2; }
      component=$2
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
    target=relay
    ;;
  exit-node)
    target=exit-node
    ;;
  packet-test)
    target=packet-test
    ;;
  *)
    echo "--component must be relay, exit-node or packet-test" >&2
    usage
    exit 2
    ;;
esac
[[ -n "$tag" ]] || { echo "--tag is required" >&2; exit 2; }
if [[ -z "$platform" ]]; then
  case "$(uname -m)" in
    x86_64|amd64) platform=linux/amd64 ;;
    arm64|aarch64) platform=linux/arm64 ;;
    *) echo "cannot infer a supported Linux platform from $(uname -m); use --platform" >&2; exit 2 ;;
  esac
fi
case "$platform" in
  linux/amd64|linux/arm64) ;;
  *) echo "--platform must be linux/amd64 or linux/arm64" >&2; exit 2 ;;
esac
command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }
docker buildx version >/dev/null || { echo "docker buildx is required" >&2; exit 2; }

# Refuse links in the allowlisted source roots before the tar pipeline. A link
# in a future checkout could otherwise make the temporary context depend on a
# path outside the repository, defeating the boundary this helper is meant to
# provide.
for input in Cargo.toml Cargo.lock rust-toolchain.toml LICENSE .cargo crates vendor; do
  input_path="$repo/$input"
  [[ -e "$input_path" && ! -L "$input_path" ]] || {
    echo "required non-symlink source input is missing: $input" >&2
    exit 1
  }
  if find "$input_path" -type l -print -quit | grep -q .; then
    echo "refusing symlink in source input: $input" >&2
    exit 1
  fi
done

context=$(mktemp -d "${TMPDIR:-/tmp}/agentuplink-source-image.XXXXXX")
cleanup() {
  rm -rf "$context"
}
trap cleanup EXIT

# These are the only source roots needed by either package. In particular,
# target/, .git/, root docs/examples, nested crate docs/examples, credentials
# and developer configuration do not enter the Docker build context. The
# Dockerfile-specific ignore file is copied into the temporary context as a
# final allowlist guard.
tar -C "$repo" -cf - Cargo.toml Cargo.lock rust-toolchain.toml LICENSE .cargo crates vendor \
  | tar -C "$context" -xf -
cp "$script_dir/Dockerfile.source" "$context/Dockerfile"
if [[ "$target" == packet-test ]]; then
  # Only the test build needs the extra tools. Reuse the same locked Rust stage.
  cat "$script_dir/packet-test.stages" >> "$context/Dockerfile"
fi
cp "$script_dir/Dockerfile.source.dockerignore" "$context/Dockerfile.dockerignore"

# State the commit only when the checkout is exactly that commit: nothing
# modified, staged or untracked. Otherwise the image reports commit=unknown,
# which is true, and deploy/check-deployment.py refuses to call it a deployment
# of any commit.
revision=""
if git -C "$repo" rev-parse --verify --quiet HEAD >/dev/null 2>&1 \
  && [[ -z "$(git -C "$repo" status --porcelain)" ]]; then
  revision=$(git -C "$repo" rev-parse HEAD)
  printf 'source commit %s (clean checkout)\n' "$revision"
else
  printf 'source commit not stated: the checkout has uncommitted or untracked files, or is not a git checkout\n' >&2
fi

docker buildx build \
  --platform "$platform" \
  --build-arg "REVISION=$revision" \
  --file "$context/Dockerfile" \
  --target "$target" \
  --tag "$tag" \
  --load \
  "$context"

docker image inspect "$tag" >/dev/null
printf 'loaded local source image %s for %s (%s)\n' "$tag" "$component" "$platform"
