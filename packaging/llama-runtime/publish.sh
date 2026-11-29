#!/usr/bin/env bash
# Publish ghcr.io/hyperme-sh/llama-runtime from deploy/agx/workload.
# Channel argument: test (version tag + :test) or prod (:prod and :latest).
set -euo pipefail

channel=${1:-}
if [[ "$channel" != test && "$channel" != prod ]]; then
  echo "usage: publish.sh test|prod" >&2
  exit 1
fi

root=$(cd "$(dirname "$0")/../.." && pwd)
dockerfile="$root/deploy/agx/workload/Dockerfile"
context="$root/deploy/agx/workload"
image=ghcr.io/hyperme-sh/llama-runtime

llama_ref=$(grep -E '^ARG LLAMA_CPP_REF=' "$dockerfile" | head -1 | cut -d= -f2)
short_sha=${GITHUB_SHA:-$(git -C "$root" rev-parse HEAD)}
short_sha=${short_sha:0:7}
version_tag="llama-${llama_ref}-${short_sha}"

if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  echo "$CR_PAT" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
fi

platform=linux/arm64
docker buildx build --platform "$platform" \
  -f "$dockerfile" \
  -t "$image:$version_tag" \
  --push \
  "$context"

case "$channel" in
  test)
    docker buildx imagetools create -t "$image:test" "$image:$version_tag"
    ;;
  prod)
    docker buildx imagetools create -t "$image:prod" -t "$image:latest" "$image:$version_tag"
    ;;
esac

echo "published $image:$version_tag channel=$channel"