#!/usr/bin/env bash
# Print the source that served an exact official image digest.
set -euo pipefail

image=${1:-}
platform=${2:-}
if [[ $# -lt 1 || $# -gt 2 || ! $image =~ ^[a-z0-9][a-z0-9_-]*(:[a-zA-Z0-9._-]+)?@sha256:[a-f0-9]{64}$ ]]; then
  echo "usage: $0 NAME[:TAG]@sha256:DIGEST [PLATFORM]" >&2
  exit 2
fi

set --
if [[ -n $platform ]]; then
  set -- --platform "$platform"
fi
for round in 1 2 3; do
  for registry in docker.io mirror.gcr.io public.ecr.aws/docker; do
    candidate="$registry/library/$image"
    if timeout 120 docker pull --quiet "$@" "$candidate" >&2; then
      printf '%s\n' "$candidate"
      exit 0
    fi
    echo "::notice::$registry did not serve $image (round $round)" >&2
  done
  if [[ $round != 3 ]]; then
    sleep $((round * 10))
  fi
done
echo "::error::no registry served $image" >&2
exit 1
