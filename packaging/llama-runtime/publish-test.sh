#!/usr/bin/env bash
# Build linux/arm64 llama-runtime and publish TEST channels (version tag + :test) to GHCR and ACR.
# CI logs in to both registries before calling this script.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"

ref=${GITHUB_REF:-$(git -C "$root" symbolic-ref -q HEAD || echo "refs/heads/main")}
version_tag=$(version_for_ref "$root" "$ref")
if [[ "$ref" != refs/heads/main ]] && [[ -f "$root/packaging/llama-runtime/VERSION" ]]; then
  want=$(semver_tag "$(tr -d '[:space:]' < "$root/packaging/llama-runtime/VERSION")")
  if [[ "$want" != "$version_tag" ]]; then
    echo "llama-runtime: tag $version_tag disagrees with VERSION ($want)" >&2
    exit 1
  fi
fi
image_refs "$version_tag"

dockerfile="$root/deploy/agx/workload/Dockerfile"
context="$root/deploy/agx/workload"
platform=linux/arm64

docker buildx build --platform "$platform" \
  -f "$dockerfile" \
  -t "$GHCR_IMAGE:$VERSION_TAG" \
  --push \
  "$context"

docker buildx imagetools create -t "$GHCR_IMAGE:test" "$GHCR_IMAGE:$VERSION_TAG"
docker buildx imagetools create -t "$ACR_IMAGE:$VERSION_TAG" "$GHCR_IMAGE:$VERSION_TAG"
docker buildx imagetools create -t "$ACR_IMAGE:test" "$GHCR_IMAGE:$VERSION_TAG"

SOURCE_SHA=${GITHUB_SHA:-$(git -C "$root" rev-parse HEAD)}
record=$(test_record_tag)

docker buildx imagetools create -t "$GHCR_IMAGE:$record" "$GHCR_IMAGE:$VERSION_TAG"
docker buildx imagetools create -t "$ACR_IMAGE:$record" "$GHCR_IMAGE:$VERSION_TAG"

digest=$(image_digest "$GHCR_IMAGE:$record")
verify_same_digest "$digest" \
  "$GHCR_IMAGE:$VERSION_TAG" "$GHCR_IMAGE:test" "$GHCR_IMAGE:$record" \
  "$ACR_IMAGE:$VERSION_TAG" "$ACR_IMAGE:test" "$ACR_IMAGE:$record"
if [[ "${GITHUB_ACTIONS:-}" == true ]] && command -v gh >/dev/null; then
  gh release view "$record" >/dev/null 2>&1 ||
    gh release create "$record" --target "$SOURCE_SHA" --prerelease \
      --title "llama-runtime TEST $SOURCE_SHA" \
      --notes "version: $VERSION_TAG
source_sha: $SOURCE_SHA
digest: $digest"
fi

echo "published $VERSION_TAG to TEST (ghcr + acr); digest=$digest"