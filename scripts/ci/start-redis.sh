#!/usr/bin/env bash
# Start the Redis that CI jobs on Linux test against, on 127.0.0.1:6379.
#
# A service container has one image source, and its job ends before the first
# step when that registry refuses: public.ecr.aws answers "Data limit exceeded"
# to runner addresses that others used before.  So this asks three registries
# for the same manifest.  The digest decides what runs, not the registry.
#
# The gates that start a Redis of their own read TUNNEL_TEST_REDIS_IMAGE, which
# this sets for later steps, so they find the image on the runner.
set -euo pipefail

readonly DIGEST=sha256:6cbef353e480a8a6e7f10ec545f13d7d3fa85a212cdcc5ffaf5a1c818b9d3798
readonly NAME=ci-redis

image=
for round in 1 2 3; do
  for registry in docker.io mirror.gcr.io public.ecr.aws/docker; do
    candidate="$registry/library/redis:8.4.0-alpine@$DIGEST"
    if timeout 120 docker pull --quiet "$candidate"; then
      image=$candidate
      break 2
    fi
    echo "::notice::$registry did not serve the pinned Redis image (round $round)"
  done
  sleep $((round * 10))
done
if [[ -z $image ]]; then
  echo "::error::no registry served the pinned Redis image"
  exit 1
fi

docker run --detach --name "$NAME" --memory 256m --publish 6379:6379 "$image" >/dev/null
for _ in $(seq 1 40); do
  if [[ $(docker exec "$NAME" redis-cli ping 2>/dev/null) == PONG ]]; then
    echo "TUNNEL_TEST_REDIS_IMAGE=$image" >>"${GITHUB_ENV:-/dev/null}"
    echo "Redis runs from $image"
    exit 0
  fi
  sleep 1
done
docker logs "$NAME" || true
echo "::error::Redis did not answer"
exit 1
