#!/usr/bin/env bash
# Publish the signed image identity before advancing the TEST channel pointer.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"
# shellcheck source=packaging/llama-runtime/registry-tags.sh
source "$root/packaging/llama-runtime/registry-tags.sh"

SOURCE_SHA=${GITHUB_SHA:?}
digest=${IMAGE_DIGEST:?}
if [[ "${GITHUB_REF:?}" != refs/heads/main ||
      ! "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ || ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "llama-runtime: invalid main source or built image digest" >&2
  exit 1
fi

version_tag=$(version_for_ref "$root" "$GITHUB_REF")
GHCR_IMAGE=$(ghcr_image)
immutable_ref="$GHCR_IMAGE:$(immutable_revision_tag "$SOURCE_SHA")"
verify_same_digest "$digest" "$immutable_ref"

pointer=$(mktemp)
trap 'rm -f -- "$pointer"' EXIT
bash "$root/packaging/llama-runtime/sign-image.sh" test "$version_tag" "$SOURCE_SHA" "$digest" "$pointer"
skip_if_superseded "$root" "$SOURCE_SHA"
retain_test_without_publication_unless_main_tip "$SOURCE_SHA"
check_runtime_pointer test "$pointer" >/dev/null
publish_runtime_pointer test "$pointer"
REGISTRY_LOOKUP_ERR="${DOCKER_CONFIG:-$HOME/.docker}/advance-latest.err"
advance_main_latest "$GHCR_IMAGE" "$digest" "$SOURCE_SHA"
advance_main_latest "$GHCR_IMAGE" "${VULKAN_DIGEST:?}" "$SOURCE_SHA" latest-vulkan
echo 'published=true' >> "${GITHUB_OUTPUT:?}"
echo "published $version_tag proof and advanced GHCR latest; digest=$digest"