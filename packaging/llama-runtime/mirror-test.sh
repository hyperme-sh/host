#!/usr/bin/env bash
# Mirror published GHCR bytes into the existing ACR repository.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"

SOURCE_SHA=${GITHUB_SHA:?}
digest=${IMAGE_DIGEST:?}
if [[ ! "$SOURCE_SHA" =~ ^[a-f0-9]{40}$ || ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "llama-runtime: invalid source or mirrored image digest" >&2
  exit 1
fi
version_tag=$(version_for_ref "$root" "${GITHUB_REF:?}")
image_refs "$version_tag"
record=$(test_record_tag)
verify_same_digest "$digest" "$GHCR_IMAGE:$record"
if docker buildx imagetools inspect "$ACR_IMAGE:$record" >/dev/null 2>&1; then
  verify_same_digest "$digest" "$ACR_IMAGE:$record"
else
  docker buildx imagetools create --prefer-index=false -t "$ACR_IMAGE:$record" "$GHCR_IMAGE@$digest"
  verify_same_digest "$digest" "$ACR_IMAGE:$record"
fi

if [[ "$GITHUB_REF" != refs/heads/main ]]; then
  exit 0
fi
skip_if_superseded "$root" "$SOURCE_SHA"
verify_same_digest "$digest" "$GHCR_IMAGE:$version_tag" "$GHCR_IMAGE:test"
docker buildx imagetools create --prefer-index=false \
  -t "$ACR_IMAGE:$version_tag" -t "$ACR_IMAGE:test" "$ACR_IMAGE@$digest"
verify_same_digest "$digest" "$ACR_IMAGE:$version_tag" "$ACR_IMAGE:test"
echo "mirrored $version_tag to ACR TEST; digest=$digest"
