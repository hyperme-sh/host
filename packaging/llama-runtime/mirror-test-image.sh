#!/usr/bin/env bash
# Mirror immutable version bytes, then advance and verify latest aliases.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"
# shellcheck source=packaging/llama-runtime/registry-tags.sh
source "$root/packaging/llama-runtime/registry-tags.sh"

source_ref=${GHCR_IMAGE:?}
target_ref=${ACR_IMAGE:?}
version=${VERSION_TAG:?}
digest=${IMAGE_DIGEST:?}
revision=${GITHUB_SHA:?}
[[ "$version" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
[[ "$revision" =~ ^[0-9a-f]{40}$ ]]

REGISTRY_LOOKUP_ERR="${DOCKER_CONFIG:?}/manifest-lookup.err"

copy() {
  docker buildx imagetools create --prefer-index=false --tag "$1" "$source_ref@$digest"
  verify_same_digest "$digest" "$1"
}

ensure_version() {
  local ref=$1
  if observed=$(remote_manifest_digest "$ref" 2>"$REGISTRY_LOOKUP_ERR"); then
    [[ "$observed" == "$digest" ]]
  elif manifest_missing "$ref"; then
    copy "$ref"
  else
    cat "$REGISTRY_LOOKUP_ERR" >&2
    return 1
  fi
}

immutable_ref="$source_ref:$(immutable_revision_tag "$revision")"
verify_same_digest "$digest" "$immutable_ref"
ensure_version "$target_ref:$version"
ensure_version "$target_ref:$(immutable_revision_tag "$revision")"
if [[ "${TEST_PROOF_READY:-false}" != true ]]; then
  echo "Verified $version. The signed proof did not advance the TEST channel." >> "$GITHUB_STEP_SUMMARY"
  exit 0
fi
if [[ "${GITHUB_RUN_ATTEMPT:-1}" != 1 ]]; then
  current=$(gh api "repos/$GITHUB_REPOSITORY/commits/main" --jq .sha)
  if [[ "$current" != "$GITHUB_SHA" ]]; then
    echo "Verified $version. A newer main revision owns latest." >> "$GITHUB_STEP_SUMMARY"
    exit 0
  fi
fi
verify_same_digest "$digest" "$source_ref:latest"
copy "$target_ref:latest"
copy "$source_ref:latest"
verify_same_digest "$digest" "$target_ref:$version" "$target_ref:$(immutable_revision_tag "$revision")"
printf 'advanced=true\n' >> "$GITHUB_OUTPUT"
printf 'Verified %s, sha-%s, and latest in GHCR and ACR (%s)\n' "$version" "$revision" "$digest" >> "$GITHUB_STEP_SUMMARY"