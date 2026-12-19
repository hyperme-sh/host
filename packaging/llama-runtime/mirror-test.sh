#!/usr/bin/env bash
# Mirror published GHCR bytes into the existing ACR repository.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"
# shellcheck source=packaging/llama-runtime/registry-tags.sh
source "$root/packaging/llama-runtime/registry-tags.sh"

SOURCE_SHA=${GITHUB_SHA:?}
digest=${IMAGE_DIGEST:?}
if [[ ! "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ || ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "llama-runtime: invalid source or mirrored image digest" >&2
  exit 1
fi
version_tag=$(version_for_ref "$root" "${GITHUB_REF:?}")
image_refs "$version_tag"
record=$(test_record_tag)
immutable_ref="$GHCR_IMAGE:$(immutable_revision_tag "$SOURCE_SHA")"
verify_same_digest "$digest" "$immutable_ref" "$GHCR_IMAGE:$record"
REGISTRY_LOOKUP_ERR="${DOCKER_CONFIG:?}/mirror-test.err"
if observed=$(remote_manifest_digest "$ACR_IMAGE:$(immutable_revision_tag "$SOURCE_SHA")" 2>"$REGISTRY_LOOKUP_ERR"); then
  verify_same_digest "$digest" "$ACR_IMAGE:$(immutable_revision_tag "$SOURCE_SHA")"
else
  if ! manifest_missing "$ACR_IMAGE:$(immutable_revision_tag "$SOURCE_SHA")"; then
    cat "$REGISTRY_LOOKUP_ERR" >&2
    exit 1
  fi
  docker buildx imagetools create --prefer-index=false \
    -t "$ACR_IMAGE:$(immutable_revision_tag "$SOURCE_SHA")" "$GHCR_IMAGE@$digest"
  verify_same_digest "$digest" "$ACR_IMAGE:$(immutable_revision_tag "$SOURCE_SHA")"
fi

if [[ "$GITHUB_REF" != refs/heads/main ]]; then
  exit 0
fi
skip_if_superseded "$root" "$SOURCE_SHA"
verify_same_digest "$digest" "$GHCR_IMAGE:latest"
docker buildx imagetools create --prefer-index=false \
  -t "$ACR_IMAGE:latest" "$GHCR_IMAGE@$digest"
verify_same_digest "$digest" "$ACR_IMAGE:latest"
echo "mirrored $version_tag to ACR; digest=$digest"