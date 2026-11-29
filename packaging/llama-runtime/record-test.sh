#!/usr/bin/env bash
# Retain the signed GHCR TEST image and record without moving the channel.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=packaging/llama-runtime/layout.sh
source "$root/packaging/llama-runtime/layout.sh"

SOURCE_SHA=${GITHUB_SHA:?}
digest=${IMAGE_DIGEST:?}
if [[ ! "$SOURCE_SHA" =~ ^[a-f0-9]{40}$ || ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "llama-runtime: invalid source or built image digest" >&2
  exit 1
fi
version_tag=$(version_for_ref "$root" "${GITHUB_REF:?}")
GHCR_IMAGE=$(ghcr_image)
record=$(test_record_tag)
verify_test_attestation "$digest" "$GITHUB_REF" "$SOURCE_SHA"
if docker buildx imagetools inspect "$GHCR_IMAGE:$record" >/dev/null 2>&1; then
  verify_same_digest "$digest" "$GHCR_IMAGE:$record"
else
  docker buildx imagetools create --prefer-index=false -t "$GHCR_IMAGE:$record" "$GHCR_IMAGE@$digest"
  verify_same_digest "$digest" "$GHCR_IMAGE:$record"
fi

if gh release view "$record" >/dev/null 2>&1; then
  recorded_digest=$(gh release view "$record" --json body --jq .body | sed -n 's/^digest: \(.*\)$/\1/p')
  if [[ "$recorded_digest" != "$digest" ]]; then
    echo "llama-runtime: TEST record digest does not match signed image" >&2
    exit 1
  fi
else
  gh release create "$record" --target "$SOURCE_SHA" --prerelease \
    --title "llama-runtime TEST $SOURCE_SHA" \
    --notes "version: $version_tag
source_sha: $SOURCE_SHA
digest: $digest
llama_cpp_ref: ${LLAMA_CPP_REF:?}
llama_cpp_commit: ${LLAMA_CPP_COMMIT:?}
cuda_base_image: ${CUDA_BASE_IMAGE:?}
cuda_base_digest: ${CUDA_BASE_DIGEST:?}"
fi
