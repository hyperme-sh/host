#!/usr/bin/env bash
# Publish the signed image identity before advancing the moving TEST channel.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"

SOURCE_SHA=${GITHUB_SHA:?}
digest=${IMAGE_DIGEST:?}
if [[ "${GITHUB_REF:?}" != refs/heads/main || ! "$SOURCE_SHA" =~ ^[a-f0-9]{40}$ || ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "llama-runtime: invalid main source or built image digest" >&2
  exit 1
fi

skip_if_superseded "$root" "$SOURCE_SHA"
version_tag=$(version_for_ref "$root" "$GITHUB_REF")
GHCR_IMAGE=$(ghcr_image)
record=$(test_record_tag)
verify_same_digest "$digest" "$GHCR_IMAGE:$record"

pointer=$(mktemp)
trap 'rm -f -- "$pointer"' EXIT
bash "$root/packaging/llama-runtime/sign-image.sh" test "$version_tag" "$SOURCE_SHA" "$digest" "$pointer"
check_runtime_pointer test "$pointer" >/dev/null

skip_if_superseded "$root" "$SOURCE_SHA"
docker buildx imagetools create --prefer-index=false \
  -t "$GHCR_IMAGE:$version_tag" -t "$GHCR_IMAGE:test" "$GHCR_IMAGE@$digest"
verify_same_digest "$digest" "$GHCR_IMAGE:$version_tag" "$GHCR_IMAGE:test"
publish_runtime_pointer test "$pointer"
echo 'published=true' >> "${GITHUB_OUTPUT:?}"
echo "published $version_tag to GHCR TEST; digest=$digest"
