#!/usr/bin/env bash
# Verify the safety invariants of one locally loaded runtime image.
#
# This is deliberately a Docker-only check: it does not build, publish, or
# contact an application endpoint. Inspect metadata and exported files before
# starting the selected binary as UID/GID 65532 with a read-only root.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage: verify-image.sh --component relay|exit-node --image IMAGE [--release-binary FILE]

IMAGE must be a locally loaded image produced by build-release-image.sh or
build-source-image.sh. FILE is the expected binary from a verified archive
for the same platform. The release workflow requires this comparison.
EOF
}

component=""
image=""
expected=""
while (($#)); do
  case "$1" in
    --component)
      (($# >= 2)) || { usage; exit 2; }
      component=$2
      shift 2
      ;;
    --image)
      (($# >= 2)) || { usage; exit 2; }
      image=$2
      shift 2
      ;;
    --release-binary)
      (($# >= 2)) && [[ -f "$2" && -s "$2" && ! -L "$2" ]] || { usage; exit 2; }
      expected=$2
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
  relay) binary=tunnel-relay ;;
  exit-node) binary=tunnel-exit-node ;;
  *) echo "--component must be relay or exit-node" >&2; usage; exit 2 ;;
esac
[[ -n "$image" ]] || { echo "--image is required" >&2; usage; exit 2; }
command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }
docker image inspect "$image" >/dev/null || {
  echo "image is not loaded locally: $image" >&2
  exit 1
}

expected_entrypoint="[\"/usr/local/bin/$binary\"]"
actual_user=$(docker image inspect --format '{{.Config.User}}' "$image")
actual_entrypoint=$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image")
title=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.title"}}' "$image")
[[ "$actual_user" == 65532:65532 ]] || {
  echo "image user is $actual_user, expected 65532:65532" >&2
  exit 1
}
[[ "$actual_entrypoint" == "$expected_entrypoint" ]] || {
  echo "image entrypoint is $actual_entrypoint, expected $expected_entrypoint" >&2
  exit 1
}
[[ -n "$title" && "$title" != '<no value>' ]] || {
  echo "image is missing its OCI title label" >&2
  exit 1
}

context=$(mktemp -d "${TMPDIR:-/tmp}/agentuplink-image-check.XXXXXX")
container=""
cleanup() {
  if [[ -n "$container" ]]; then
    docker rm -f "$container" >/dev/null 2>&1 || true
  fi
  rm -rf "$context"
}
trap cleanup EXIT

archive="$context/image.tar"
container=$(docker create --network none --pull=never "$image")
docker export --output "$archive" "$container"

listing="$context/listing"
tar -tf "$archive" >"$listing"
grep -Fx "usr/local/bin/$binary" "$listing" >/dev/null || {
  echo "selected application binary is missing from the image" >&2
  exit 1
}
# Distroless cc retains dpkg ownership/status metadata under /etc and /var;
# reject executable command paths, rather than treating that harmless metadata
# as a bundled package manager.
grep -Eq '(^|/)(bin|usr/bin)/(sh|bash|dash|apt|apt-get|dpkg)$' "$listing" && {
  echo "image contains a shell or package-manager executable" >&2
  exit 1
}
grep -Eq '(^|/)libgcc_s\.so\.1$' "$listing" || {
  echo "image is missing libgcc_s.so.1" >&2
  exit 1
}
grep -Eq '(^|/)etc/ssl/certs/ca-certificates\.crt$' "$listing" || {
  echo "image is missing the system CA bundle" >&2
  exit 1
}

# Avoid a slash inside an awk character class: the system awk on macOS parses
# that form differently from mawk/gawk even though the intent is unambiguous.
app_count=$(awk 'index($0, "usr/local/bin/") == 1 && length($0) > 14 && index(substr($0, 15), "/") == 0 { count++ } END { print count + 0 }' "$listing")
[[ "$app_count" == 1 ]] || {
  echo "expected exactly one application file under /usr/local/bin, found $app_count" >&2
  exit 1
}

if [[ -n "$expected" ]]; then
  if ! tar -xOf "$archive" "usr/local/bin/$binary" | cmp -s - "$expected"; then
    echo "image binary does not match the verified release" >&2
    exit 1
  fi
  echo "verified $component binary against the native archive"
fi

runtime=(--rm --pull=never --network none --read-only --cap-drop=ALL
         --security-opt=no-new-privileges=true --user 65532:65532
         --tmpfs "/tmp:rw,noexec,nosuid,nodev,mode=1777")
echo "starting $image --help with read-only root, no capabilities and UID 65532"
docker run "${runtime[@]}" "$image" --help >/dev/null
if docker run "${runtime[@]}" --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1; then
  echo "image unexpectedly contains an executable /bin/sh" >&2
  exit 1
fi

echo "verified $image: $component, OCI metadata, nonroot hardened start, no shell, one app binary, libgcc and CA bundle"
